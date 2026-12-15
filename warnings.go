package emailvalidation

import "strconv"

// WarningCode identifies a nonfatal RFC finding.
// PHP equivalent: Egulias\EmailValidator\Warning\Warning::CODE.
type WarningCode int

const (
	// WarningNoDNSMXRecord identifies the NoDNSMXRecord warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\NoDNSMXRecord.
	WarningNoDNSMXRecord WarningCode = 6
	// WarningTLD identifies the TLD warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\TLD.
	WarningTLD WarningCode = 9
	// WarningQuotedString identifies the QuotedString warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\QuotedString.
	WarningQuotedString WarningCode = 11
	// WarningAddressLiteral identifies the AddressLiteral warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\AddressLiteral.
	WarningAddressLiteral WarningCode = 12
	// WarningIPV6Deprecated identifies the IPV6Deprecated warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\IPV6Deprecated.
	WarningIPV6Deprecated WarningCode = 13
	// WarningComment identifies the Comment warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\Comment.
	WarningComment WarningCode = 17
	// WarningCFWSWithFWS identifies the CFWSWithFWS warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\CFWSWithFWS.
	WarningCFWSWithFWS WarningCode = 18
	// WarningQuotedPart identifies the QuotedPart warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\QuotedPart.
	WarningQuotedPart WarningCode = 36
	// WarningDeprecatedComment identifies the DeprecatedComment warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\DeprecatedComment.
	WarningDeprecatedComment WarningCode = 37
	// WarningCFWSNearAt identifies the CFWSNearAt warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\CFWSNearAt.
	WarningCFWSNearAt WarningCode = 49
	// WarningLocalTooLong identifies the LocalTooLong warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\LocalTooLong.
	WarningLocalTooLong WarningCode = 64
	// WarningEmailTooLong identifies the EmailTooLong warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\EmailTooLong.
	WarningEmailTooLong WarningCode = 66
	// WarningDomainLiteral identifies the DomainLiteral warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\DomainLiteral.
	WarningDomainLiteral WarningCode = 70
	// WarningObsoleteDTEXT identifies the ObsoleteDTEXT warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\ObsoleteDTEXT.
	WarningObsoleteDTEXT WarningCode = 71
	// WarningIPV6GroupCount identifies the IPV6GroupCount warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\IPV6GroupCount.
	WarningIPV6GroupCount WarningCode = 72
	// WarningIPV6DoubleColon identifies the IPV6DoubleColon warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\IPV6DoubleColon.
	WarningIPV6DoubleColon WarningCode = 73
	// WarningIPV6BadChar identifies the IPV6BadChar warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\IPV6BadChar.
	WarningIPV6BadChar WarningCode = 74
	// WarningIPV6MaxGroups identifies the IPV6MaxGroups warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\IPV6MaxGroups.
	WarningIPV6MaxGroups WarningCode = 75
	// WarningIPV6ColonStart identifies the IPV6ColonStart warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\IPV6ColonStart.
	WarningIPV6ColonStart WarningCode = 76
	// WarningIPV6ColonEnd identifies the IPV6ColonEnd warning.
	// PHP equivalent: Egulias\EmailValidator\Warning\IPV6ColonEnd.
	WarningIPV6ColonEnd WarningCode = 77
)

// Warning describes a finding that does not make an address invalid under RFCValidation.
// PHP equivalent: Egulias\EmailValidator\Warning\Warning.
type Warning struct {
	// Code identifies the warning.
	Code WarningCode
	// Message describes the warning and may include raw input tokens.
	Message string
	// RFCNumber identifies the relevant RFC when the warning specifies one.
	RFCNumber int
}

// String formats the warning with its RFC and internal code.
// PHP equivalent: Egulias\EmailValidator\Warning\Warning::__toString.
func (w Warning) String() string {
	return w.Message + " rfc: " + strconv.Itoa(w.RFCNumber) + "internal code: " + strconv.Itoa(int(w.Code))
}

var warningDefinitions = map[WarningCode]Warning{
	WarningNoDNSMXRecord:     {WarningNoDNSMXRecord, "No MX DSN record was found for this email", 5321},
	WarningTLD:               {WarningTLD, "RFC5321, TLD", 0},
	WarningQuotedString:      {WarningQuotedString, "Quoted String found between %s and %s", 0},
	WarningAddressLiteral:    {WarningAddressLiteral, "Address literal in domain part", 5321},
	WarningIPV6Deprecated:    {WarningIPV6Deprecated, "Deprecated form of IPV6", 5321},
	WarningComment:           {WarningComment, "Comments found in this email", 0},
	WarningCFWSWithFWS:       {WarningCFWSWithFWS, "Folding whites space followed by folding white space", 0},
	WarningQuotedPart:        {WarningQuotedPart, "Deprecated Quoted String found between %d and %d", 0},
	WarningDeprecatedComment: {WarningDeprecatedComment, "Deprecated comments", 0},
	WarningCFWSNearAt:        {WarningCFWSNearAt, "Deprecated folding white space near @", 0},
	WarningLocalTooLong:      {WarningLocalTooLong, "Local part is too long, exceeds 64 chars (octets)", 5322},
	WarningEmailTooLong:      {WarningEmailTooLong, "Email is too long, exceeds 254", 0},
	WarningDomainLiteral:     {WarningDomainLiteral, "Domain Literal", 5322},
	WarningObsoleteDTEXT:     {WarningObsoleteDTEXT, "Obsolete DTEXT in domain literal", 5322},
	WarningIPV6GroupCount:    {WarningIPV6GroupCount, "Group count is not IPV6 valid", 5322},
	WarningIPV6DoubleColon:   {WarningIPV6DoubleColon, "Double colon found after IPV6 tag", 5322},
	WarningIPV6BadChar:       {WarningIPV6BadChar, "Bad char in IPV6 domain literal", 5322},
	WarningIPV6MaxGroups:     {WarningIPV6MaxGroups, "Reached the maximum number of IPV6 groups allowed", 5321},
	WarningIPV6ColonStart:    {WarningIPV6ColonStart, ":: found at the start of the domain literal", 5322},
	WarningIPV6ColonEnd:      {WarningIPV6ColonEnd, ":: found at the end of the domain literal", 5322},
}
