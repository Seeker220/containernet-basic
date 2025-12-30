import pandas as pd
import numpy as np
import pickle
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import classification_report, accuracy_score

# 1. Load Data
DATA_PATH = "training_data.csv"
print(f"[*] Loading dataset from {DATA_PATH}...")
df = pd.read_csv(DATA_PATH)

# 2. Preprocess
# Drop MAC as it causes overfitting to specific devices
# We must ensure specific columns are used.
# The CSV has: pck_size ... entropy, MAC, Protocol, Label
# We want: pck_size ... entropy, Protocol
# So we drop MAC.

print(f"[*] Initial Shape: {df.shape}")

# Identify columns
# Assuming 'MAC' and 'Label' are the non-feature columns
# 'Protocol' is a feature.

X = df.drop(columns=['MAC', 'Label'])
y = df['Label']

# Data Cleaning: Coerce invalid values to numeric (errors='coerce') and fill NaNs with 0
# This fixes the "could not convert string to float: 'b'" error
X = X.apply(pd.to_numeric, errors='coerce').fillna(0)

# Verify feature count
# We expect 113 features (112 base + 1 Protocol)
# But wait, in extract_code.py output, Protocol was added separately.
# In feature_extractor.py I produce 112 features + 1 proto_id = 113.
# Let's check X.shape[1]
print(f"[*] Feature Count: {X.shape[1]}")

# 3. Encode Labels
le = LabelEncoder()
y_encoded = le.fit_transform(y)
labels = le.classes_
print(f"[*] Classes: {labels}")

# 4. Train/Test Split
X_train, X_test, y_train, y_test = train_test_split(X, y_encoded, test_size=0.2, random_state=42)

# 5. Train Model
# 5. Train Model
print("[*] Training XGBoost Classifier...")
# simple XGBoost setup
rf = XGBClassifier(n_estimators=50, max_depth=10, learning_rate=0.1, n_jobs=-1, random_state=42)
rf.fit(X_train, y_train)

# 6. Evaluate
preds = rf.predict(X_test)
acc = accuracy_score(y_test, preds)
print(f"[*] Validation Accuracy: {acc:.4f}")
print(classification_report(y_test, preds, target_names=labels))

# 7. Save Artifacts
print("[*] Saving model and encoder...")
with open("rf_model.pkl", "wb") as f:
    pickle.dump(rf, f)

with open("label_encoder.pkl", "wb") as f:
    pickle.dump(le, f)
    
print("[+] Done!")
