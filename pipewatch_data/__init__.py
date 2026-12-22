"""Bundled, offline advisory data for pipewatch's action reputation checks.

JSON only, so the data can be updated without touching code. Each file
carries its own `checked` date, `max_age_days`, source and update note;
pipewatch warns when a dataset is older than its max age. See DECISIONS.md
(PW-I2) for provenance and the update procedure.
"""
