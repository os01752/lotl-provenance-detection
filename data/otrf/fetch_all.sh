#!/bin/bash
# Download all 114 OTRF Windows host datasets and their metadata (about 60 MB)
# into data/otrf/all/. Used by the held-out evaluation (src/eval_otrf.py).
set -e
cd "$(dirname "$0")"
mkdir -p all/zips all/meta all/json
if [ ! -d all/repo ]; then
  GIT_LFS_SKIP_SMUDGE=1 git clone -q --depth 1 --filter=blob:limit=200k --no-checkout \
    https://github.com/OTRF/Security-Datasets all/repo
fi
cd all/repo
git ls-tree -r HEAD --name-only | grep -E '^datasets/atomic/windows/.*/host/.*\.zip$' | while read p; do
  t=$(echo "$p" | cut -d/ -f4); b=$(basename "$p"); out="../zips/${t}__${b}"
  [ -s "$out" ] || git show "HEAD:$p" > "$out"
done
git ls-tree -r HEAD --name-only | grep '^datasets/atomic/_metadata/SDWIN' | while read p; do
  git show "HEAD:$p" > "../meta/$(basename "$p")"
done
cd ..
for z in zips/*.zip; do d=json/$(basename "${z%.zip}"); [ -d "$d" ] || { mkdir -p "$d"; unzip -q -o "$z" -d "$d"; }; done
echo "datasets: $(ls zips | wc -l)  metadata: $(ls meta | wc -l)"
