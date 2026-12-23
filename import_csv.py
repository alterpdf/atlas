"""
ATLAS v2 — Fast Bulk CSV Importer for Neon (PostgreSQL)

Run this script ONCE on your own computer to load your 27 MB CSV straight into
your private Neon database without uploading the CSV to GitHub or timing out Render.

Requirements (one-time install on your computer):
    pip install psycopg2-binary

Usage:
    python import_csv.py
"""

import csv
import getpass
import io
import os
import sys

try:
    import psycopg2
except ImportError:
    print("Missing library. Run:  pip install psycopg2-binary")
    sys.exit(1)

CSV_COLUMNS = [
    "id", "name", "nickname", "common_name", "birthdate", "id_card",
    "phone", "workplace", "address", "father", "mother", "notes",
    "sex", "house_name", "island", "source", "atoll", "district",
]

DB_COLUMNS = [
    "code", "name", "nickname", "common_name", "birthdate", "id_card",
    "phone", "workplace", "address", "father", "mother", "notes",
    "sex", "house_name", "island", "source", "atoll", "district",
    "region", "tag", "status", "summary",
]


def detect_delimiter(sample: str) -> str:
    tabs = sample.count("\t")
    commas = sample.count(",")
    return "\t" if tabs > commas else ","


def clean_val(v: str | None) -> str:
    if v is None:
        return ""
    return v.replace("\r", " ").replace("\n", " ").replace("\t", " ").strip()


def ensure_columns(cur):
    """Add new person columns safely if they don't exist yet."""
    extra_cols = [
        ("nickname", "VARCHAR(140) DEFAULT ''"),
        ("common_name", "VARCHAR(180) DEFAULT ''"),
        ("birthdate", "VARCHAR(60) DEFAULT ''"),
        ("id_card", "VARCHAR(80) DEFAULT ''"),
        ("phone", "VARCHAR(120) DEFAULT ''"),
        ("workplace", "VARCHAR(200) DEFAULT ''"),
        ("address", "TEXT DEFAULT ''"),
        ("father", "VARCHAR(180) DEFAULT ''"),
        ("mother", "VARCHAR(180) DEFAULT ''"),
        ("notes", "TEXT DEFAULT ''"),
        ("sex", "VARCHAR(40) DEFAULT ''"),
        ("house_name", "VARCHAR(180) DEFAULT ''"),
        ("island", "VARCHAR(140) DEFAULT ''"),
        ("source", "VARCHAR(140) DEFAULT ''"),
        ("atoll", "VARCHAR(100) DEFAULT ''"),
        ("district", "VARCHAR(140) DEFAULT ''"),
    ]
    for col, coltype in extra_cols:
        cur.execute(f"ALTER TABLE persons ADD COLUMN IF NOT EXISTS {col} {coltype}")

    for idx_col in ["name", "id_card", "phone", "island", "atoll", "house_name", "common_name", "nickname"]:
        cur.execute(f"CREATE INDEX IF NOT EXISTS ix_persons_{idx_col} ON persons ({idx_col})")


def main():
    print("=== ATLAS v2 Bulk CSV Importer ===")
    csv_path = input("Drag or paste the path to your CSV file: ").strip().strip('"').strip("'")
    if not os.path.exists(csv_path):
        print(f"File not found: {csv_path}")
        sys.exit(1)

    db_url = getpass.getpass("Paste your Neon DATABASE_URL (hidden while typing): ").strip()
    if not db_url:
        print("DATABASE_URL is required.")
        sys.exit(1)
    if db_url.startswith("postgres://"):
        db_url = db_url.replace("postgres://", "postgresql://", 1)

    print("Connecting to Neon...")
    conn = psycopg2.connect(db_url)
    conn.autocommit = False
    cur = conn.cursor()

    ensure_columns(cur)
    conn.commit()

    # Load existing codes so re-running never duplicates records
    cur.execute("SELECT code FROM persons")
    existing_codes = {r[0] for r in cur.fetchall()}
    print(f"Existing records in database: {len(existing_codes):,}")

    with open(csv_path, "r", encoding="utf-8-sig", errors="replace", newline="") as f:
        sample = f.read(4096)
        f.seek(0)
        delim = detect_delimiter(sample)
        print(f"Detected delimiter: {'TAB' if delim == chr(9) else 'COMMA'}")

        reader = csv.DictReader(f, delimiter=delim)
        if reader.fieldnames:
            reader.fieldnames = [h.strip().lower() for h in reader.fieldnames]

        batch_buf = io.StringIO()
        batch_count = 0
        total_inserted = 0
        skipped = 0

        def flush_batch():
            nonlocal batch_buf, batch_count, total_inserted
            if batch_count == 0:
                return
            batch_buf.seek(0)
            cols_sql = ", ".join(DB_COLUMNS)
            cur.copy_expert(
                f"COPY persons ({cols_sql}) FROM STDIN WITH (FORMAT csv, DELIMITER E'\\t', NULL '')",
                batch_buf,
            )
            conn.commit()
            total_inserted += batch_count
            print(f"  Imported {total_inserted:,} records...", flush=True)
            batch_buf = io.StringIO()
            batch_count = 0

        writer = csv.writer(batch_buf, delimiter="\t", quoting=csv.QUOTE_MINIMAL)
        for i, row in enumerate(reader, start=1):
            raw_id = clean_val(row.get("id"))
            code = f"CSV-{raw_id}" if raw_id else f"CSV-ROW-{i}"
            if code in existing_codes:
                skipped += 1
                continue
            existing_codes.add(code)

            name = clean_val(row.get("name")) or clean_val(row.get("common_name")) or code
            island = clean_val(row.get("island"))
            atoll = clean_val(row.get("atoll"))
            region = " · ".join(x for x in [atoll, island] if x)
            notes = clean_val(row.get("notes"))

            vals = [
                code,
                name[:180],
                clean_val(row.get("nickname"))[:140],
                clean_val(row.get("common_name"))[:180],
                clean_val(row.get("birthdate"))[:60],
                clean_val(row.get("id_card"))[:80],
                clean_val(row.get("phone"))[:120],
                clean_val(row.get("workplace"))[:200],
                clean_val(row.get("address")),
                clean_val(row.get("father"))[:180],
                clean_val(row.get("mother"))[:180],
                notes,
                clean_val(row.get("sex"))[:40],
                clean_val(row.get("house_name"))[:180],
                island[:140],
                clean_val(row.get("source"))[:140],
                atoll[:100],
                clean_val(row.get("district"))[:140],
                region[:140],
                clean_val(row.get("source"))[:60] or "Imported",
                "verified",
                notes,
            ]
            writer.writerow(vals)
            batch_count += 1

            if batch_count >= 10000:
                flush_batch()
                writer = csv.writer(batch_buf, delimiter="\t", quoting=csv.QUOTE_MINIMAL)

        flush_batch()

    cur.close()
    conn.close()
    print(f"\nDone! Imported {total_inserted:,} new records (skipped {skipped:,} already in DB).")


if __name__ == "__main__":
    main()
