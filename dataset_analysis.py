import pandas as pd
import joblib

from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

# -----------------------------
# Load Dataset
# -----------------------------
df = pd.read_csv("dataset/UNSW_NB15_training-set.csv")

# Remove unnecessary column
df.drop("id", axis=1, inplace=True)

# Encode categorical columns
encoders = {}

categorical_columns = ["proto", "service", "state", "attack_cat"]

for column in categorical_columns:
    le = LabelEncoder()
    df[column] = le.fit_transform(df[column])
    encoders[column] = le

# -----------------------------
# Features and Target
# -----------------------------
X = df.drop(["label", "attack_cat"], axis=1)

y = df["label"]

# -----------------------------
# Split Dataset
# -----------------------------
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42
)

print("Training Records :", len(X_train))
print("Testing Records  :", len(X_test))

# -----------------------------
# Train Model
# -----------------------------
model = RandomForestClassifier(
    n_estimators=100,
    random_state=42
)

model.fit(X_train, y_train)

# -----------------------------
# Prediction
# -----------------------------
y_pred = model.predict(X_test)

# -----------------------------
# Evaluation
# -----------------------------
accuracy = accuracy_score(y_test, y_pred)

print("\nAccuracy")
print(f"{accuracy*100:.2f}%")

print("\nClassification Report")
print(classification_report(y_test, y_pred))

print("\nConfusion Matrix")
print(confusion_matrix(y_test, y_pred))

# -----------------------------
# Save Model
# -----------------------------
joblib.dump(model, "model/cyber_model.pkl")

print("\nModel Saved Successfully!")


joblib.dump(encoders, "model/label_encoders.pkl")

print("Encoders Saved Successfully!")

# -----------------------------
# Feature Importance
# -----------------------------
importance = pd.DataFrame({
    "Feature": X.columns,
    "Importance": model.feature_importances_
})

importance = importance.sort_values(by="Importance", ascending=False)

print("\nTop 15 Important Features")
print(importance.head(15))