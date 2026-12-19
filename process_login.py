
import pandas as pd
import json
from pathlib import Path

# Project folder
BASE_DIR = Path(__file__).parent

# Original RBA dataset location
INPUT_FILE = Path(
    r"C:\Users\aksha\Downloads\archive (1)\rba-dataset.csv"
)

# Processed output location
OUTPUT_FILE = BASE_DIR / "data" / "processed" / "login_data_processed.json"

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

# Columns needed for SentinelAI
required_columns = [
    "Login Timestamp",
    "User ID",
    "IP Address",
    "Country",
    "Login Successful",
    "Is Attack IP",
    "Is Account Takeover"
]

total_records = 0

# Read the large CSV in batches
with open(OUTPUT_FILE, "w", encoding="utf-8") as output:
    output.write("[\n")
    first_record = True

    for chunk in pd.read_csv(
        INPUT_FILE,
        usecols=required_columns,
        chunksize=10000
    ):
        chunk = chunk.dropna(
            subset=["Login Timestamp", "IP Address"]
        )

        records = chunk.to_dict(orient="records")

        for record in records:
            if not first_record:
                output.write(",\n")

            output.write(
                json.dumps(record, default=str)
            )

            first_record = False
            total_records += 1

        print("Processed records:", total_records)

    output.write("\n]")

print("\nLogin dataset processing completed!")
print("Total processed records:", total_records)
print("Saved file:", OUTPUT_FILE)
