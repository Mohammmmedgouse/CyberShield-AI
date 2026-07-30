import pandas as pd
from sklearn.preprocessing import LabelEncoder

# Load dataset
df = pd.read_csv("dataset/UNSW_NB15_training-set.csv")

# Remove unnecessary column
df = df.drop("id", axis=1)

# Convert categorical columns into numbers
encoder = LabelEncoder()

categorical_columns = ["proto", "service", "state", "attack_cat"]

for column in categorical_columns:
    df[column] = encoder.fit_transform(df[column])

print(df.head())

print("\nData Types After Encoding")
print(df.dtypes)