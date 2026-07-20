# app.py
from flask import Flask, render_template, request
import joblib
import numpy as np
import re
from preprocess import extract_features_list, FEATURE_ORDER
from get_page_text import get_webpage_text

# Initialize Flask
app = Flask(__name__)

# Load models and vectorizer
phase1_model = joblib.load('phase1_model.pkl')
phase2_model = joblib.load('phase2_model.pkl')
vectorizer = joblib.load('vectorizer.pkl')

# Routes
@app.route('/')
def home():
    return render_template('index.html')

@app.route('/predict', methods=['POST'])
def predict():
    url = request.form['url'].strip()
    if not url:
        return render_template('index.html', prediction_text="Invalid URL", confidence="0%")

    # --- Phase 1: URL-based features ---
    features_list = extract_features_list(url)
    
    # If rule-based flag or SSL missing, consider high phishing probability
    rule_flag = features_list[0]
    ssl_val = features_list[12]
    print("Rule:",rule_flag,"SSL_VAL:",ssl_val)
    if rule_flag == 1 or ssl_val == -1:
        phase1_pred = 1.0
    else:
        features_array = np.array(features_list[1:]).reshape(1, -1)
        if features_array.shape[1] != 19:
            raise ValueError(f"Expected 19 features, got {features_array.shape[1]}")
        print(phase1_model.classes_)
        phase1_pred = phase1_model.predict_proba(features_array)[0][1]

    # --- Phase 2: Content-based text ---
    page_text = get_webpage_text(url)
    page_text_norm = page_text.lower()
    page_text_norm = re.sub(r'[^a-z0-9\s]', ' ', page_text_norm)

    text_len = len(page_text_norm or "")
    if text_len < 100:
        # Very short page, ignore Phase 2
        phase2_pred = 0.0
    else:
        text_features_array = vectorizer.transform([page_text_norm])
        phase2_pred = phase2_model.predict_proba(text_features_array)[0][1]

    print("Phase1:",phase1_pred,"Phase2:",phase2_pred)
    # --- Combine Phase 1 and Phase 2 predictions ---
    final_pred = combine_phase_scores(features_list, phase1_pred, phase2_pred, text_len)

    # Final label
    label = "Phishing" if final_pred >= 0.5 else "Legitimate"

    # --- Build security checklist from already-extracted features ---
    feat = dict(zip(FEATURE_ORDER, features_list))
    security_checks = [
        {"name": "SSL Certificate", "passed": feat.get('ssl_self_signed') != -1},
        {"name": "DNS Records", "passed": feat.get('dns_has_a', -1) == 1},
        {"name": "Domain Registration", "passed": feat.get('rdap_domain_age_days', -1) != -1},
        {"name": "URL Structure", "passed": feat.get('url_length', 0) <= 75 and feat.get('num_hyphens', 0) <= 3},
    ]

    # --- Analysis stats ---
    analysis_stats = {
        "features_count": len(features_list) - 1,   # exclude rule_based flag
        "content_length": text_len,
    }

    return render_template(
        'index.html',
        prediction_text=f"{label} Website",
        confidence=f"{(final_pred if label == 'Phishing' else 1 - final_pred) * 100:.2f}%",
        analyzed_url=url,
        is_phishing=(label == "Phishing"),
        final_confidence_val=round((final_pred if label == "Phishing" else 1 - final_pred) * 100, 2),
        security_checks=security_checks,
        analysis_stats=analysis_stats,
    )

# Combine phase scores safely
def combine_phase_scores(features_list, phase1_pred, phase2_pred, text_len):
    """
    Combines phase1 (URL-based) and phase2 (content-based) scores safely
    without over-weighting content length.
    """
    # Dynamic weighting
    if text_len < 100:
        weight1, weight2 = 0.8, 0.2
    elif text_len > 2000:
        weight1, weight2 = 0.45, 0.55  # cap phase2 weight to 0.55 max
    else:
        weight1, weight2 = 0.5, 0.5

    # Boost Phase1 if SSL is valid and rule-based flag is 0
    ssl_val = features_list[12]
    rule_flag = features_list[0]
    if ssl_val != -1 and rule_flag == 0:
        weight1 += 0.1
        weight2 -= 0.1

    # Clamp weights to [0.2,0.8] to avoid extremes
    weight1 = min(max(weight1, 0.2), 0.8)
    weight2 = min(max(weight2, 0.2), 0.8)

    combined = weight1 * phase1_pred + weight2 * phase2_pred

    # Rule-based and SSL boosts
    if ssl_val == -1:
        combined += 0.1 * (1 - combined)
    if rule_flag == 1:
        combined += 0.15 * (1 - combined)

    # Clamp final probability
    combined = max(0.0, min(1.0, combined))
    return combined

if __name__ == "__main__":
    app.run(debug=True)
