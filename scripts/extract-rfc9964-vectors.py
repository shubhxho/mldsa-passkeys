#!/usr/bin/env python3
"""Pull the Appendix A examples out of RFC 9964 into test/vectors/rfc9964.json.

    curl -sSfLO https://www.rfc-editor.org/rfc/rfc9964.txt
    python3 scripts/extract-rfc9964-vectors.py rfc9964.txt
"""
import json
import re
import sys

ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]

text = open(sys.argv[1]).read()
lines = [
    l for l in text.split("\n")
    if "\f" not in l and not re.match(r"^(Prorock & Steele|RFC 9964 )", l)
]
text = "\n".join(lines)
start = text.rindex("\nAppendix A.  Examples")
end = text.index("\nAcknowledgments", start)

examples = []
for block in re.findall(r"\n\{\n(.*?)\n\}\n", text[start:end], re.S):
    # Long strings are wrapped onto lines with no indentation; glue them back.
    joined = ""
    for line in block.split("\n"):
        if not line.strip():
            continue
        joined += ("\n" + line) if line.startswith(" ") else line
    examples.append(json.loads("{" + joined + "\n}"))

assert len(examples) == 6, len(examples)
out = {"jose": [], "cose": []}
for i, ex in enumerate(examples):
    alg = ALGS[i % 3]
    common = {
        "alg": alg,
        "seed": ex["priv"],
        "publicKey": ex["raw_public_key"],
        "toBeSigned": ex["raw_to_be_signed"],
        "signature": ex["raw_signature"],
    }
    if "jwk" in ex:
        out["jose"].append({**common, "kid": ex["jwk"]["kid"]})
    else:
        out["cose"].append({**common, "coseKey": ex["key"]})

json.dump(out, open("test/vectors/rfc9964.json", "w"), indent=2)
print("wrote", sum(len(v) for v in out.values()), "vectors")
