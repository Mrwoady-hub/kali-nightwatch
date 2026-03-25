.PHONY: run test check

run:
	./nightwatch

test:
	python3 -m unittest discover -s tests -p 'test_*.py'

check:
	python3 -m py_compile server.py
	node --check static/app.js
	node --check static/text.js
