
import pandas as pd
import json
from pathlib import Path

BASE_DIR = Path(__file__).parent

INPUT_FILE = Path(
    r"C:\Users\aksha\Downloads\archive (1)\rba-dataset.csv"
)

OUTPUT_FILE = (
    BASE_DIR / "data" / "processed" / "login_demo.json"
)

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

# Columns required for SentinelAI
columns = [
    "index",
    "Login Timestamp",
    "User ID",
    "IP Address",
    "Country",
    "Login Successful",
    "Is Attack IP",
    "Is Account Takeover"
]

# Maximum records to collect from each category
LIMIT = 100

samples = {
    "failed": [],
    "attack_ip": [],
    "account_takeover": [],
    "normal": []
}

counts = {
    category: 0 for category in samples
}

# Read the original CSV in batches
for chunk in pd.read_csv(
    INPUT_FILE,
    usecols=columns,
    dtype={
        "index": "string",
        "User ID": "string",
        "IP Address": "string"
    },
    chunksize=5000
):

    # Convert TRUE/FALSE values into Boolean conditions
    success = (
        chunk["Login Successful"]
        .astype(str).str.lower().eq("true")
    )

    attack = (
        chunk["Is Attack IP"]
        .astype(str).str.lower().eq("true")
    )

    takeover = (
        chunk["Is Account Takeover"]
        .astype(str).str.lower().eq("true")
    )

    categories = {
        "failed": chunk["Login Successful"].astype(str).str.lower().eq("false"),
        "attack_ip": attack,
        "account_takeover": takeover,
        "normal": success & ~attack & ~takeover
    }

    for category, condition in categories.items():

        remaining = LIMIT - counts[category]

        if remaining <= 0:
            continue

        candidates = chunk.loc[condition]

        if len(candidates) == 0:
            continue

        selected = candidates.sample(
            n=min(remaining, len(candidates)),
            random_state=42
        )

        samples[category].append(selected)
        counts[category] += len(selected)

    # Stop when all four categories have enough records
    if all(count >= LIMIT for count in counts.values()):
        break

# Combine the selected records
frames = []

for category in samples:
    if samples[category]:
        frames.extend(samples[category])

if not frames:
    raise ValueError("No matching login records were found.")

result = pd.concat(frames, ignore_index=True)

# Remove duplicate original records
result = result.drop_duplicates(subset=["index"])

# Save the smaller dataset
records = result.to_dict(orient="records")

with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
    json.dump(records, file, indent=2, default=str)

print("\nLogin demo dataset created!")
print("Unique records saved:", len(records))
print("Category sample counts:", counts)
print("Output file:", OUTPUT_FILE)
