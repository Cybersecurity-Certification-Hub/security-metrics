package cch.metrics.tls_dh_group

import rego.v1

test_compliant_when_dh_group_is_allowed if {
	fixture := {"transportEncryption": {"cipherSuites": [{"dhGroup": ["2048"]}]}}
	applicable with input as fixture
	compliant with input as fixture
}

test_not_compliant_when_dh_group_is_too_weak if {
	fixture := {"transportEncryption": {"cipherSuites": [{"dhGroup": ["1024"]}]}}
	applicable with input as fixture
	not compliant with input as fixture
}

test_not_compliant_when_one_cipher_suite_has_weak_dh_group if {
	fixture := {"transportEncryption": {"cipherSuites": [
		{"dhGroup": ["2048"]},
		{"dhGroup": ["1024"]},
	]}}
	applicable with input as fixture
	not compliant with input as fixture
}

test_not_applicable_when_dh_group_is_missing if {
	fixture := {"transportEncryption": {"cipherSuites": [{"macAlgorithm": "SHA-256"}]}}
	not applicable with input as fixture
}

test_not_applicable_when_cipher_suites_missing if {
	fixture := {"transportEncryption": {}}
	not applicable with input as fixture
}

test_not_applicable_when_no_transport_encryption_present if {
	fixture := {"type": ["NetworkService"]}
	not applicable with input as fixture
}

test_finds_transport_encryption_at_any_nesting_level if {
	fixture := {"nic": {"transportEncryption": {"cipherSuites": [{"dhGroup": ["3072"]}]}}}
	applicable with input as fixture
	compliant with input as fixture
}
