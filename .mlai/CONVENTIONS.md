# Conventions

## Guards (added after a mistake repeated)
- Before calling UI work done, render it in the browser at 390px and 1280px and check overflow, clipped text, overlap and contrast.
- Generated HTML (report.py, web.py) must wrap long tokens: code needs `overflow-wrap:anywhere`, and so do reference links. A 74-character file path in a requirements list scrolled the 390px report sideways by 117px; `word-break` only on `article h3 code` and `td code` was not enough.
