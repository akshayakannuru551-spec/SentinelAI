
import pandas as pd

print("SentinelAI Dataset Inspection")

# Check phishing dataset
phishing_file = "data/raw/phishing_email.csv"

phishing = pd.read_csv(phishing_file, nrows=5)

print("\nPHISHING DATASET")
print("Columns:", phishing.columns.tolist())
print(phishing.head())

print("\nLABEL COUNTS:")
print(phishing["label"].value_counts())
print("\nFULL DATASET LABEL COUNTS:")

label_counts = {}

for chunk in pd.read_csv(
    phishing_file,
    chunksize=100000
):
    counts = chunk["label"].value_counts()

    for label, count in counts.items():
        label_counts[label] = label_counts.get(label, 0) + count

print(label_counts)


# RBA Login Dataset Inspection

login_file = r"C:\Users\aksha\Downloads\archive (1)\rba-dataset.csv"

print("\nLOGIN DATASET")

login = pd.read_csv(login_file, nrows=5)

print("Columns:")
print(login.columns.tolist())

print("\nFirst 5 login records:")
print(login.head().to_string())
