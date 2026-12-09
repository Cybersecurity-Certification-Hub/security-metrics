package cch.metrics.restrict_rdp

import rego.v1

test_compliant_when_rdp_port_is_restricted if {
	fixture := {
		"type": ["NetworkInterface"],
		"accessRestriction": {"l3Firewall": {"restrictedPorts": ["3389"]}},
	}
	applicable with input as fixture
	compliant with input as fixture
}

test_not_compliant_when_rdp_port_is_not_restricted if {
	fixture := {
		"type": ["NetworkInterface"],
		"accessRestriction": {"l3Firewall": {"restrictedPorts": ["22"]}},
	}
	applicable with input as fixture
	not compliant with input as fixture
}

test_not_applicable_when_not_a_network_interface if {
	fixture := {
		"type": ["NetworkService"],
		"accessRestriction": {"l3Firewall": {"restrictedPorts": ["3389"]}},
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
