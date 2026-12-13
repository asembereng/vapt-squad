# vapt-squad project page

Served at <https://asembereng.github.io/vapt-squad/> from the `gh-pages` branch.

A static page with no framework, no web fonts and no third-party requests (a Content Security
Policy in the page enforces that). `.nojekyll` makes GitHub Pages serve the files as they are.

## Build and preview

```sh
python site/build.py                     # index.html and assets/js/data.js
python -m http.server -d site 8000       # then open http://localhost:8000
```

`build.py` fills `index.template.html` with the skill version from `SKILL.md` and the team
diagram (`assets/team.svg.part`), and turns `benchmarks/results/results.csv` into
`assets/js/data.js` for the results chart. Edit the template, not `index.html`. Numbers written
in the prose (packs, roles, profiles, severity agreement) are updated by hand.

## Publish

Copy the built files to the `gh-pages` branch:

```sh
python site/build.py
git worktree add /tmp/gh-pages gh-pages
rsync -a --delete --exclude .git --exclude build.py --exclude index.template.html \
      --exclude 'assets/team.svg.part' --exclude README.md site/ /tmp/gh-pages/
cd /tmp/gh-pages && git add -A && git commit -m "site: update" && git push
```
