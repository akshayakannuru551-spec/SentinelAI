
import pandas as pd
import json
from pathlib import Path

# Project folder
BASE_DIR = Path(__file__).parent

# Input and output files
INPUT_FILE = BASE_DIR / "data" / "raw" / "phishing_email.csv"
OUTPUT_FILE = BASE_DIR / "data" / "processed" / "phishing_data_processed.json"
OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

# Read the original CSV
df = pd.read_csv(INPUT_FILE)

# Remove rows with missing email text or labels
df = df.dropna(subset=["text_combined", "label"])

# Remove duplicate emails
df = df.drop_duplicates(subset=["text_combined"])

# Keep only the required columns
df = df[["text_combined", "label"]]

# Convert records into JSON
records = df.to_dict(orient="records")

# Save processed data
with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
    json.dump(records, file, indent=2, ensure_ascii=False)

print("Phishing dataset processing completed!")
print("Total processed emails:", len(records))
print("Saved file:", OUTPUT_FILE)
