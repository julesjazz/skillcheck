# skillcheck — run skillscan.sh against a skill folder or .skill/.zip bundle.
#
#   make scan TARGET=~/Downloads/some-skill.skill
#   make last          # show the newest report
#
# A leading ~ is expanded here, since zsh doesn't expand it after "=" on the
# command line. Reports land in ./analysis/ next to this Makefile.

SHELL  := /bin/bash
# Run through bash explicitly so the script doesn't need its executable bit.
SCAN   := bash ./skillscan.sh
TARGET ?=

# ~/foo -> $HOME/foo
TARGET_PATH := $(patsubst ~%,$(HOME)%,$(TARGET))

# Absolute path to this project's tmp/, so purge never acts on a relative path.
TMP_DIR := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))/tmp

.PHONY: scan last purge help
.DEFAULT_GOAL := help

help:
	@echo "make scan TARGET=<path>   scan a skill dir, .skill or .zip (~ allowed)"
	@echo "make last                 print the newest report"
	@echo "make purge                empty tmp/ (keeps tmp/.gitignore)"

scan:
	@[ -n "$(TARGET)" ] || { echo "usage: make scan TARGET=~/path/to/skill" >&2; exit 3; }
	@[ -e "$(TARGET_PATH)" ] || { echo "not found: $(TARGET_PATH)" >&2; exit 3; }
	@$(SCAN) "$(TARGET_PATH)"

# Removes everything directly under tmp/ except .gitignore. Top level only, so a
# .gitignore inside an extracted bundle can't keep its folder alive.
purge:
	@[ -d "$(TMP_DIR)" ] || { echo "no tmp/ dir, nothing to purge"; exit 0; }
	@n=$$(find "$(TMP_DIR)" -mindepth 1 -maxdepth 1 ! -name .gitignore | wc -l | tr -d ' '); \
	 find "$(TMP_DIR)" -mindepth 1 -maxdepth 1 ! -name .gitignore -exec rm -rf -- {} +; \
	 echo "purged $$n item(s) from $(TMP_DIR)"

last:
	@f=$$(ls -t analysis/analysis-* 2>/dev/null | head -1); \
	 [ -n "$$f" ] || { echo "no reports yet" >&2; exit 1; }; \
	 echo "== $$f"; cat "$$f"
