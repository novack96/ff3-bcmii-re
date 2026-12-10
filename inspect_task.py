import re
from collections import Counter

with open("disasm/BV6N-14C094-AS_full.asm", "r", errors="ignore") as f:
    text = f.read()

directives = Counter(re.findall(r'\b(\.[a-zA-Z_]\w*)', text))
print("Directives/pseudo-ops counts anywhere in asm:")
for d, c in directives.most_common():
    print(f"  {d}: {c}")
