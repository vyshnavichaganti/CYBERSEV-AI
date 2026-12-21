# CYBERSEV-AI Machine Learning Pipeline

## 1. Pipeline Architecture
```text
Raw Advisory Text + CPE Metadata (t=0)
                  │
                  ▼
       Text Cleaning & Normalization
                  │
                  ▼
     TF-IDF Vectorization (Word + Char)
                  │
                  ▼
   Class-Weighted Logistic Regression (exp3)
                  │
                  ▼
  Predicted Severity + Calibrated Confidence %
                  │
                  ▼
     Linear Feature Attribution Weights (+) / (-)
```

## 2. Feature Extraction & Vectorization
- **Word TF-IDF**: Unigram & Bigram TF-IDF features ($10,000$ max features).
- **Char N-Gram TF-IDF**: Character n-grams ($3\text{--}5$ bounds) capturing technical error tokens, register offsets, and memory addresses.
- **Combined Matrix**: Concatenated TF-IDF sparse matrix (`X_combined`).

## 3. Model Training & Balancing Strategy
- **Algorithm**: Class-Weighted Logistic Regression (`class_weight='balanced'`).
- **Optimization**: L-BFGS solver with L2 regularization ($C=1.0$).
- **Class Balance**: Inverse class frequency weighting handles label imbalance across LOW, MEDIUM, HIGH, and CRITICAL classes.

## 4. Explainability Method
Linear feature attribution computes:
$$\text{Attribution}_i = w_i \times x_i$$
Where $w_i$ is the model coefficient for feature $i$ in the predicted severity class, and $x_i$ is the TF-IDF weight.
- **Positive Contributors ($+$)**: Tokens driving prediction toward the assigned severity.
- **Negative Contributors ($-$)**: Tokens resisting assigned severity toward adjacent classes.
