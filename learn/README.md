# The learning site

Explains the whole project in 12 chapters, for readers without security knowledge. Open `index.html` with a double-click: no server, no internet, no key.

| File | Content |
|---|---|
| `index.html`, `chapters/` | the pages |
| `css/base.css`, `js/shell.js` | shared design, top bar, contents, glossary pop-ups, quiz |
| `js/words.js` | the glossary |
| `js/data.js` | all results, made by `python -m learn.build_data` from the reports. Do not edit it by hand |
| `css/NN.css`, `js/NN.js` | what only chapter NN needs |

To give it to somebody, copy the folder `learn/` without `__pycache__` (or zip it) and tell them to open `index.html`.
Check after a change: `python -m pytest tests/test_learning_site.py`.
The pictures of the dashboard in `img/` show result numbers. Take them again if the reports change.
