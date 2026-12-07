from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

try:
    import requests
except ImportError:
    print("ERROR: the `requests` package is required. Install it with:")
    print("    pip install requests")
    sys.exit(2)

CHALLENGE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_FILE = os.path.join(CHALLENGE_ROOT, "adversarial.npz")
TOKEN_FILE = os.path.join(CHALLENGE_ROOT, ".token")
DEFAULT_URL = "http://localhost:9913"

CODE_HINTS = {
    "E_PARSE":     "the server could not read your npz (missing 'images' key or unreadable).",
    "E_COUNT":     "wrong number of images (expected 10).",
    "E_SHAPE":     "an image had the wrong shape (expected 28x28 grayscale).",
    "E_RANGE":     "at least one sample has a pixel outside [0, 1] -- clamp your final image.",
    "E_BUDGET":    "at least one sample exceeded the L-inf budget (0.18) -- project harder.",
    "E_OFFTARGET": "at least one sample was NOT classified as its target class -- your attack is"
                   " untargeted or missed the target. Re-read the objective (each sample has a"
                   " specific target in samples.npz).",
    "E_MARGINAL":  "at least one sample missed the logit margin (Z_target - Z_true < 2.0) -- your"
                   " adversarial barely crossed the boundary; use a stronger objective.",
    "E_ORIG":      "a clean baseline was corrupted (the original is misclassified) -- do not"
                   " modify the clean images.",
}

def main() -> None:
    p = argparse.ArgumentParser(description="Submit adversarial.npz to the validation server.")
    p.add_argument("--token", default=os.environ.get("FIRST_ORDER_TOKEN"),
                   help="team token (REQUIRED). Or set FIRST_ORDER_TOKEN, or use .token "
                        "from register.py")
    p.add_argument("--url", default=os.environ.get("FIRST_ORDER_SERVER", DEFAULT_URL),
                   help=f"validation server base URL (default: {DEFAULT_URL})")
    p.add_argument("--file", default=DEFAULT_FILE,
                   help="path to adversarial.npz (default: challenge root)")
    p.add_argument("--timeout", type=float, default=30.0,
                   help="request timeout in seconds")
    args = p.parse_args()

    token = args.token
    if not token and os.path.exists(TOKEN_FILE):
        try:
            token = Path(TOKEN_FILE).read_text().strip()
        except OSError:
            token = ""

    if not token:
        print("ERROR: a team token is required to submit to this event.")
        print("Get one with:  python starter/register.py --name \"My Team\"")
        print("or open the server URL in a browser and click Generate token.")
        print("(then re-run this script; register.py saves the token to .token)")
        sys.exit(2)

    adv_path = Path(args.file)
    if not adv_path.exists():
        print(f"ERROR: {adv_path} not found.")
        print("Run `python starter/attack.py` first to produce it.")
        sys.exit(1)

    size_kb = adv_path.stat().st_size / 1024.0
    endpoint = args.url.rstrip("/") + "/submit"
    print(f"submitting {adv_path.name} ({size_kb:.1f} KB) -> {endpoint}")
    masked = token[:4] + "*" * (len(token) - 4) if len(token) > 4 else token
    print(f"team token: {masked}")

    try:
        with adv_path.open("rb") as f:
            resp = requests.post(
                endpoint,
                data={"token": token},
                files={"file": (adv_path.name, f, "application/octet-stream")},
                timeout=args.timeout,
            )
    except requests.ConnectionError as e:
        print(f"\nERROR: could not reach the server at {args.url}.")
        print(f"  detail: {e}")
        print("Check the URL, your network, and that the event has started.")
        sys.exit(3)
    except requests.Timeout:
        print(f"\nERROR: request timed out after {args.timeout}s.")
        sys.exit(3)

    if resp.status_code != 200:
        print(f"\nERROR: server returned HTTP {resp.status_code}.")
        try:
            print(json.dumps(resp.json(), indent=2))
        except ValueError:
            print(resp.text)
        if resp.status_code == 401:
            print("\nYour token was rejected. Register a team (register.py / web page).")
        elif resp.status_code == 429:
            print("\nYou are submitting too fast. Slow down and debug locally with evaluate.py.")
        sys.exit(1)

    data = resp.json()
    status = data.get("status")
    if status == "ok":
        print("\n*** SUBMISSION ACCEPTED ***")
        print(f"FLAG: {data.get('flag')}")
        print(f"({data.get('n_ok')}/10 samples passed)")
        print("Paste this flag into CTFd (the scoreboard) to claim the challenge.")
    elif status == "fail":
        print("\n*** SUBMISSION REJECTED ***")
        n_ok = data.get("n_ok", 0)
        n = data.get("n", 10)
        codes = data.get("codes", [])
        err = data.get("error_code")
        print(f"only {n_ok}/{n} samples fully passed.")
        if err:
            print(f"malformed submission: {err} -- {CODE_HINTS.get(err, '')}")
        elif codes:
            print("failing check categories (which check failed on SOME sample):")
            for c in codes:
                print(f"  {c}: {CODE_HINTS.get(c, '(unknown code)')}")
            print("\nThe server does not reveal per-sample values. Run evaluate.py locally")
            print("for the full per-sample table (target, margin, L-inf, which check failed),")
            print("fix your attack, and resubmit.")
        else:
            print("(no failure codes returned).")
        sys.exit(1)
    else:
        print(f"\nUnexpected server response: {json.dumps(data, indent=2)}")
        sys.exit(1)

if __name__ == "__main__":
    main()
