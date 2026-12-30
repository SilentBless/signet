BLOOD ?= blood

.PHONY: check verify-ct
check:
	$(BLOOD) check
	$(BLOOD) lint
	$(BLOOD) test --release

verify-ct:
	BLOOD=$(BLOOD) python3 tools/ct_audit/run_audit.py
