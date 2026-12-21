#!/usr/bin/env bats
# SPDX-FileCopyrightText: 2025-2026 VectoDE
#
# SPDX-License-Identifier: MIT

# Fuzzing of the input parsers with a deterministic generator: the input of iteration N is derived from sha256(N),
# so a failure is reproducible with the same iteration number and the test never flakes.
setup() {
	load helpers
	lss_test_setup
	CONF=${BATS_TEST_TMPDIR}/lss.conf
}

# fuzz_line SEED: 64 characters of the tricky set, one per hex digit of sha256(SEED).
fuzz_line() {
	local hex i index
	local pool="LSS_ =#\"'\`\$();&|/<>{}[]!*?:-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	hex=$(printf '%s' "$1" | sha256sum)
	hex=${hex%% *}
	for ((i = 0; i < ${#hex}; i++)); do
		index=$((16#${hex:i:1} % ${#pool}))
		printf '%s' "${pool:index:1}"
	done
}

@test "fuzz: a random configuration file is parsed or refused, nothing else" {
	local i key status
	for ((i = 1; i <= 100; i++)); do
		{ fuzz_line "file-$i"; printf '\nLSS_FUZZ_%s=1\n' "$i"; } >"${CONF}"
		run config_load_file "${CONF}"
		status=${status}
		[ "${status}" -le 1 ] || {
			echo "iteration $i: unexpected exit ${status}"
			return 1
		}
		if [ "${status}" -eq 0 ]; then
			config_load_file "${CONF}"
			for key in "${!LSS_CFG_FILE[@]}"; do
				[[ ${key} =~ ^LSS_[A-Z0-9_]+$ ]] || {
					echo "iteration $i: unexpected key ${key}"
					return 1
				}
			done
			LSS_CFG_FILE=()
		fi
	done
}

@test "fuzz: a random --set pair is accepted or refused, nothing else" {
	local i status
	for ((i = 1; i <= 100; i++)); do
		run config_set_arg "$(fuzz_line "set-$i")"
		status=${status}
		[ "${status}" -le 1 ] || {
			echo "iteration $i: unexpected exit ${status}"
			return 1
		}
	done
}
