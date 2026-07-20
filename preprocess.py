# preprocess.py
import requests
import socket
import ssl
import dns.resolver
from urllib.parse import urlparse
from bs4 import BeautifulSoup
import re
from dateutil import parser as dateparser
import math
import unicodedata
from difflib import SequenceMatcher
from datetime import datetime

# SETTINGS
rdap_timeout = 6
http_timeout = 10
selenium_enabled = True
selenium_headless = True
selenium_page_timeout = 20

# Quick Risk Check
def quick_risk_check(url):
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()

        # [MOD] Normalize but don't over-strip: keep hyphens and dots
        norm_domain = unicodedata.normalize('NFKD', domain)
        ascii_domain = re.sub(r'[^\w\.-]', '', norm_domain)

        brands = ['trezor', 'metamask', 'binance', 'paypal', 'coinbase']
        sim = max(SequenceMatcher(None, ascii_domain, b).ratio() for b in brands)

        free_hosts = ['vercel.app', 'github.io', 'netlify.app', 'firebaseapp.com']
        is_free = any(h in ascii_domain for h in free_hosts)

        return sim > 0.8 or is_free
    except Exception:
        return False

# Utilities
def entropy(prob_list):
    e = 0.0
    for p in prob_list:
        if p > 0:
            e -= p * math.log2(p)
    return e

# Lexical Features
def lexical_features(url):
    url = str(url)
    url_len = len(url)
    num_dots = url.count('.')
    num_hyphens = url.count('-')
    num_digits = sum(c.isdigit() for c in url)
    char_probs = [url.count(c)/len(url) for c in set(url)] if len(url) > 0 else [1.0]
    entropy_val = round(entropy(char_probs), 3)
    return {
        'url_length': url_len,
        'num_dots': num_dots,
        'num_hyphens': num_hyphens,
        'num_digits': num_digits,
        'entropy': entropy_val
    }

# RDAP + DNS Features
def rdap_dns_features(domain):
    features = {
        'rdap_domain_age_days': -1,
        'rdap_registrar_present': -1,
        'dns_has_a': -1,
        'dns_a_count': -1,
        'dns_mx_count': -1,
        'dns_ns_count': -1
    }

    domain = domain.split(':')[0]
    if not domain or domain.count('.') == 0:   # [MOD] skip invalid domains
        return features

    try:
        rdap_url = f"https://rdap.org/domain/{domain}"
        r = requests.get(rdap_url, timeout=rdap_timeout)
        if r.status_code == 200:
            j = r.json()
            creation, expiry = None, None
            if 'events' in j and isinstance(j['events'], list):
                for ev in j['events']:
                    action = str(ev.get('eventAction', '')).lower()
                    date_str = ev.get('eventDate') or ev.get('eventDateTime') or ev.get('date')
                    if not date_str:
                        continue
                    try:
                        dt = dateparser.parse(date_str)
                    except:
                        dt = None
                    if dt is None:
                        continue
                    if any(k in action for k in ['registration', 'create', 'created']):
                        creation = creation or dt
                    if any(k in action for k in ['expire', 'expiration']):
                        expiry = expiry or dt

            # [MOD] If expiry missing, use today as reference (safer than -1)
            if creation:
                ref_date = expiry or datetime.utcnow()
                features['rdap_domain_age_days'] = max((ref_date - creation).days, 0)

            registrar_present = 0
            if 'registrar' in j and j['registrar']:
                registrar_present = 1
            elif 'entities' in j and isinstance(j['entities'], list) and len(j['entities']) > 0:
                registrar_present = 1
            features['rdap_registrar_present'] = registrar_present
    except Exception:
        pass

    # DNS fallback
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 5

        try:
            a_answer = resolver.resolve(domain, 'A')
            features['dns_a_count'] = len(a_answer)
            features['dns_has_a'] = 1 if len(a_answer) > 0 else 0
        except:
            features['dns_a_count'], features['dns_has_a'] = 0, 0

        try:
            features['dns_mx_count'] = len(resolver.resolve(domain, 'MX'))
        except:
            features['dns_mx_count'] = 0

        try:
            features['dns_ns_count'] = len(resolver.resolve(domain, 'NS'))
        except:
            features['dns_ns_count'] = 0

    except Exception:
        features['dns_a_count'] = features['dns_has_a'] = features['dns_mx_count'] = features['dns_ns_count'] = -1

    return features

# SSL Features
def ssl_features(domain):
    # [MOD] Skip if domain seems invalid or port closed
    if not domain or domain.count('.') == 0:
        return {'ssl_self_signed': -1, 'ssl_common_name_len': -1, 'ssl_sig_alg': -1}

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                subject = dict(x[0] for x in cert.get('subject', ())) if cert.get('subject') else {}
                issuer = dict(x[0] for x in cert.get('issuer', ())) if cert.get('issuer') else {}
                common_name = subject.get('commonName', '')
                sig_alg = cert.get('signatureAlgorithm', '') or cert.get('sigalg', '')
                self_signed = 1 if subject and issuer and subject == issuer else 0
                sig_alg_flag = 0 if 'sha1' in str(sig_alg).lower() else 1
                return {
                    'ssl_self_signed': self_signed,
                    'ssl_common_name_len': len(common_name) if common_name else 0,
                    'ssl_sig_alg': sig_alg_flag
                }
    except Exception:
        return {'ssl_self_signed': -1, 'ssl_common_name_len': -1, 'ssl_sig_alg': -1}

# Main feature extraction
def extract_features_single(url):
    parsed = urlparse(url)
    domain = parsed.netloc or parsed.path
    if domain.endswith('/'):
        domain = domain[:-1]

    feats = {}
    feats['rule_based_suspicious'] = int(quick_risk_check(url))
    feats.update(lexical_features(url))
    feats.update(rdap_dns_features(domain))
    feats.update(ssl_features(domain))

    # Placeholders for redirect/JS/dynamic
    feats['redirect_count'] = 0
    feats['meta_refresh'] = 0
    feats['final_url_diff'] = 0
    feats['js_redirect'] = 0
    feats['meta_refresh_dynamic'] = 0

    return feats

FEATURE_ORDER = [
    'rule_based_suspicious', 'url_length', 'num_dots', 'num_hyphens', 'num_digits', 'entropy',
    'rdap_domain_age_days', 'rdap_registrar_present',
    'dns_has_a', 'dns_a_count', 'dns_mx_count', 'dns_ns_count',
    'ssl_self_signed', 'ssl_common_name_len', 'ssl_sig_alg',
    'redirect_count', 'meta_refresh', 'final_url_diff', 'js_redirect', 'meta_refresh_dynamic'
]

def extract_features_list(url):
    features_dict = extract_features_single(url)
    features_list = []
    for name in FEATURE_ORDER:
        v = features_dict.get(name, 0)
        if v is None:
            v = 0
        features_list.append(v)
    return features_list
