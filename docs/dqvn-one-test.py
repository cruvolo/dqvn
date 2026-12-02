import re,sys
path=sys.argv[1]
want=sys.argv[2]
res=None
with open(path,errors="replace") as f:
    for line in f:
        m=re.match(r"\[(PASS|FAIL|SKIP)\]\s+([0-9.]+)s (\S+)",line)
        if m and m.group(3)==want:
            res=(m.group(1),m.group(2))
if res is None:
    print("NO RESULT LINE for",want)
else:
    print(f"{res[0]} {res[1]}s {want}")
