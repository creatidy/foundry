# One canonical Compose; .env is optional for the ordinary local defaults.
COMPOSE := docker compose $(if $(wildcard .env),--env-file .env) -f compose.yaml
.DEFAULT_GOAL := start

.PHONY: install first-run issue-work kilo mi-advice strata-models start bootstrap runtime-check config preflight tls-check build up tls-up down ps logs local-tls-init local-tls-up

export LOCAL_TLS_PROJECT LOCAL_TLS_ADOPT_PROJECT FOUNDRY_MI_DIR FOUNDRY_MI_SHA256 FOUNDRY_MI_IMAGE_ID
export FOUNDRY_SR_CHECKOUT
export ISSUE FOUNDRY_ROUTER_ORIGIN FOUNDRY_WORK_DIR FOUNDRY_KERNEL_PYTHON
export MODEL MINIMUM_CONTEXT

first-run:
	@python3 scripts/first_run.py

.PHONY: setup-model first-task
setup-model first-task:
	@python3 -I scripts/setup_model.py $@

kilo:
	@python3 scripts/router_kilo.py

mi-advice:
	@python3 scripts/router_kilo.py --advice

strata-models:
	@python3 scripts/router_kilo.py --strata-models

issue-work:
	@"$${FOUNDRY_KERNEL_PYTHON:-python3}" -I scripts/issue_work.py

install:
	@python3 scripts/local_runtime.py --install

.PHONY: update
update:
	@python3 scripts/local_runtime.py --update

start:
	@python3 scripts/local_runtime.py

bootstrap:
	@python3 scripts/local_runtime.py --bootstrap

runtime-check:
	@python3 scripts/local_runtime.py --check

local-tls-init:
	@python3 scripts/local_tls_init.py

local-tls-up:
	@python3 scripts/local_tls_up.py

config:
	$(COMPOSE) config --quiet

preflight:
	python3 scripts/tls_preflight.py

tls-check:
	@python3 scripts/tls_check.py

build:
	FOUNDRY_ROUTER_IMAGE=foundry-sr-mi:23f87e3-local $(COMPOSE) build router

up:
	@python3 scripts/local_tls_up.py --local-http

tls-up:
	@python3 scripts/local_tls_up.py --tls

down:
	$(COMPOSE) down

ps:
	$(COMPOSE) ps

logs:
	$(COMPOSE) logs --tail=100
