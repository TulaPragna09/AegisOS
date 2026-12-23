"""Download and extract documented UCI datasets for AegisOS offline ML training."""

from __future__ import annotations

import hashlib
import pathlib
import zipfile
import requests

DATASETS = {
    "url_phiusiil": {
        "url": "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
        "subdir": "phiusiil",
    },
    "sms_spam_collection": {
        "url": "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip",
        "subdir": "sms_spam",
    },
    "naticusdroid": {
        "url": "https://archive.ics.uci.edu/static/public/722/data.csv",
        "subdir": "naticusdroid",
        "filename": "naticusdroid_permissions.csv",
    },
}


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download_and_extract(base_dir: pathlib.Path) -> None:
    raw_dir = base_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    for key, info in DATASETS.items():
        target_dir = raw_dir / info["subdir"]
        if target_dir.exists() and any(target_dir.iterdir()):
            print(f"[SKIP] {key}: already extracted at {target_dir}")
            continue

        is_csv = info["url"].endswith(".csv")
        download_path = (
            target_dir / info.get("filename", "data.csv")
            if is_csv
            else raw_dir / f"{info['subdir']}.zip"
        )
        target_dir.mkdir(parents=True, exist_ok=True)

        print(f"[DOWN] {key}: fetching {info['url']} ...")
        resp = requests.get(info["url"], timeout=120, stream=True)
        resp.raise_for_status()
        with download_path.open("wb") as f:
            for chunk in resp.iter_content(chunk_size=1024 * 256):
                if chunk:
                    f.write(chunk)

        digest = sha256_file(download_path)
        print(f"[HASH] {key}: sha256={digest} size={download_path.stat().st_size} bytes")

        if not is_csv:
            with zipfile.ZipFile(download_path, "r") as zf:
                zf.extractall(target_dir)
            download_path.unlink()
        extracted = [p.name for p in target_dir.rglob("*") if p.is_file()]
        print(f"[DONE] {key}: ready files -> {extracted}")


if __name__ == "__main__":
    download_and_extract(pathlib.Path(__file__).resolve().parent)
