.PHONY: test eval check dev

test:
	cd engine && python3 -m unittest discover -s tests -t .

# Regenerate results/scorecard.json and the copy the web report reads, from the raw traces.
eval:
	cd engine && python3 -m provguard.evaluate

check:
	./check.sh

dev:
	npm install && npm run dev
