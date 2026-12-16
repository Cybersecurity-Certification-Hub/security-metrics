package cch.metrics.l_3_firewall_restricted_ports

import rego.v1

test_compliant_when_all_restricted_ports_are_within_target if {
	fixture := {
		"type": ["NetworkInterface"],
		"accessRestriction": {"l3Firewall": {"restrictedPorts": ["22", "80"]}},
	}
	applicable with input as fixture
	compliant with input as fixture
}

test_compliant_when_restricted_ports_are_a_subset_of_target if {
	fixture := {
		"type": ["NetworkInterface"],
		"accessRestriction": {"l3Firewall": {"restrictedPorts": ["22"]}},
	}
	applicable with input as fixture
	compliant with input as fixture
}

test_not_compliant_when_a_restricted_port_is_outside_target if {
	fixture := {
		"type": ["NetworkInterface"],
		"accessRestriction": {"l3Firewall": {"restrictedPorts": ["22", "443"]}},
	}
	applicable with input as fixture
	not compliant with input as fixture
}

test_not_applicable_when_not_a_network_interface if {
	fixture := {
		"type": ["NetworkService"],
		"accessRestriction": {"l3Firewall": {"restrictedPorts": ["22", "80"]}},
	}
	not applicable with input as fixture
}

test_not_applicable_when_restricted_ports_missing if {
	fixture := {
		"type": ["NetworkInterface"],
		"accessRestriction": {"l3Firewall": {}},
	}
	not applicable with input as fixture
}
