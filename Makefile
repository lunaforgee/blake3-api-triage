CFLAGS ?= -O2 -Wall -Wextra -Wpedantic

blake3-triage: blake3_triage.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 $(LDFLAGS) -o $@ $< $(LDLIBS)

.PHONY: clean
clean:
	rm -f blake3-triage
