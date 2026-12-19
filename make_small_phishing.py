
import json
import random
from pathlib import Path

# Original dataset
input_file = Path("data/processed/phishing_data_processed.json")

# New smaller dataset
output_file = Path("data/processed/phishing_demo.json")

print("Reading original phishing dataset...")

with open(input_file, "r", encoding="utf-8") as file:
    emails = json.load(file)

# Separate legitimate and phishing emails
legitimate = [
    email for email in emails
    if str(email.get("label", "")).strip() == "0"
    and str(email.get("text_combined", "")).strip()
]

phishing = [
    email for email in emails
    if str(email.get("label", "")).strip() == "1"
    and str(email.get("text_combined", "")).strip()
]

# Check that enough examples exist
if len(legitimate) < 50 or len(phishing) < 50:
    raise ValueError("Not enough emails for a balanced 100-record dataset.")

# Select 50 from each category
random.seed(42)

small_dataset = (
    random.sample(legitimate, 50)
    + random.sample(phishing, 50)
)

random.shuffle(small_dataset)

# Save the new dataset
with open(output_file, "w", encoding="utf-8") as file:
    json.dump(small_dataset, file, indent=2)

print("Small dataset created successfully!")
print("Total emails:", len(small_dataset))
print("Legitimate:", sum(
    str(email["label"]).strip() == "0"
    for email in small_dataset
))
print("Phishing:", sum(
    str(email["label"]).strip() == "1"
    for email in small_dataset
))
print("Saved at:", output_file)
