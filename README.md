# Phishing Website Detection

## Overview
This project is a machine learning-based phishing website detection system that identifies whether a website is legitimate or phishing using a two-phase detection pipeline.

## Features
- URL-based phishing detection
- Content-based phishing detection
- Ensemble prediction using both models
- Flask web interface
- Confidence score for predictions

## Tech Stack
- Python
- Flask
- Scikit-learn
- XGBoost
- BeautifulSoup
- Requests
- HTML/CSS

## Project Structure

```
Phishing-Website-Detection/
│── app.py
│── preprocess.py
│── get_page_text.py
│── phase1_model.pkl
│── phase2_model.pkl
│── vectorizer.pkl
│── requirements.txt
│── README.md
│── templates/
│── static/
```

## Installation

1. Clone the repository

```bash
git clone https://github.com/<your-username>/phishing-website-detection.git
```

2. Install dependencies

```bash
pip install -r requirements.txt
```

3. Run the application

```bash
python app.py
```

## Models Used

### Phase 1
- URL lexical and metadata features
- XGBoost classifier

### Phase 2
- Webpage text extraction
- TF-IDF Vectorizer
- Logistic Regression classifier

## Future Improvements
- JavaScript feature extraction
- Deep learning models
- Real-time browser extension

## Author

Ananyasri M