#!/usr/bin/env bash
# Runs the public onboarding path exactly as a new developer would, on any OS with bash.
# Usage: tools/verify_onboarding.sh   (from the repository root; needs network on first build)
set -euo pipefail
cd "$(dirname "$0")/.."
step() { printf '\n== %s\n' "$*"; }
step "toolchain";            rustup show active-toolchain; cargo --version
step "tests";                cargo test --workspace --locked
step "quickstart example";   cargo run --locked -p kryptn-sdk --example quickstart
step "conformance";          cargo run --locked -p kryptn-cli -- conformance run
for d in sdk-demo "sandbox run" fenced-demo reconcile-demo recovery-durable-demo root-install-demo policy-rollover-demo; do
  step "demo: $d";           cargo run --locked -p kryptn-cli -- $d
done
step "api docs";             cargo doc --workspace --no-deps --locked
printf '\nONBOARDING VERIFIED on %s\n' "$(uname -srm)"
