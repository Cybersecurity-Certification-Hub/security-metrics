package cch.metrics.tls_dh_group

import data.cch.all_compliant
import data.cch.comparison_result
import rego.v1

default applicable := false

default compliant := false

# Finds transportEncryption directly under input or at any nesting level.
transport_encryptions contains enc if {
	walk(input, [path, enc])
	count(path) > 0
	path[count(path) - 1] == "transportEncryption"
	is_object(enc)
}

# Collects all dhGroup arrays discovered across all cipherSuites of all
# transportEncryption objects.
dh_group_arrays := [
	dh_group |
	some enc in transport_encryptions
	is_array(enc.cipherSuites)
	some cipher_suite in enc.cipherSuites
	is_object(cipher_suite)
	is_array(cipher_suite.dhGroup)
	dh_group := cipher_suite.dhGroup
]

# At least one dhGroup array must be present for the metric to be applicable.
applicable if {
	count(dh_group_arrays) > 0

	# Every collected dhGroup array must be non-empty.
	every dh_group in dh_group_arrays {
		count(dh_group) > 0
	}
}

# Creates one comparison result per discovered dhGroup array.
results := [
	comparison_result("*.transportEncryption.cipherSuites.dhGroup", dh_group) |
	some dh_group in dh_group_arrays
]

compliant if {
	applicable
	count(results) > 0

	all_compliant(results)
}
