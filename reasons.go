package emailvalidation

// ReasonKind identifies a PHP reason class independently of its numeric code.
// PHP equivalent: Egulias\EmailValidator\Result\Reason\Reason.
type ReasonKind string

const (
	// ReasonKindAtextAfterCFWS identifies the AtextAfterCFWS reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\AtextAfterCFWS.
	ReasonKindAtextAfterCFWS ReasonKind = "AtextAfterCFWS"
	// ReasonKindCRLFAtTheEnd identifies the CRLFAtTheEnd reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\CRLFAtTheEnd.
	ReasonKindCRLFAtTheEnd ReasonKind = "CRLFAtTheEnd"
	// ReasonKindCRLFX2 identifies the CRLFX2 reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\CRLFX2.
	ReasonKindCRLFX2 ReasonKind = "CRLFX2"
	// ReasonKindCRNoLF identifies the CRNoLF reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\CRNoLF.
	ReasonKindCRNoLF ReasonKind = "CRNoLF"
	// ReasonKindCharNotAllowed identifies the CharNotAllowed reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\CharNotAllowed.
	ReasonKindCharNotAllowed ReasonKind = "CharNotAllowed"
	// ReasonKindCommaInDomain identifies the CommaInDomain reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\CommaInDomain.
	ReasonKindCommaInDomain ReasonKind = "CommaInDomain"
	// ReasonKindCommentsInIDRight identifies the CommentsInIDRight reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\CommentsInIDRight.
	ReasonKindCommentsInIDRight ReasonKind = "CommentsInIDRight"
	// ReasonKindConsecutiveAt identifies the ConsecutiveAt reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\ConsecutiveAt.
	ReasonKindConsecutiveAt ReasonKind = "ConsecutiveAt"
	// ReasonKindConsecutiveDot identifies the ConsecutiveDot reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\ConsecutiveDot.
	ReasonKindConsecutiveDot ReasonKind = "ConsecutiveDot"
	// ReasonKindDomainAcceptsNoMail identifies the DomainAcceptsNoMail reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\DomainAcceptsNoMail.
	ReasonKindDomainAcceptsNoMail ReasonKind = "DomainAcceptsNoMail"
	// ReasonKindDomainHyphened identifies the DomainHyphened reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\DomainHyphened.
	ReasonKindDomainHyphened ReasonKind = "DomainHyphened"
	// ReasonKindDomainTooLong identifies the DomainTooLong reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\DomainTooLong.
	ReasonKindDomainTooLong ReasonKind = "DomainTooLong"
	// ReasonKindDotAtEnd identifies the DotAtEnd reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\DotAtEnd.
	ReasonKindDotAtEnd ReasonKind = "DotAtEnd"
	// ReasonKindDotAtStart identifies the DotAtStart reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\DotAtStart.
	ReasonKindDotAtStart ReasonKind = "DotAtStart"
	// ReasonKindEmptyReason identifies the EmptyReason reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\EmptyReason.
	ReasonKindEmptyReason ReasonKind = "EmptyReason"
	// ReasonKindExceptionFound identifies the ExceptionFound reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\ExceptionFound.
	ReasonKindExceptionFound ReasonKind = "ExceptionFound"
	// ReasonKindExpectingATEXT identifies the ExpectingATEXT reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\ExpectingATEXT.
	ReasonKindExpectingATEXT ReasonKind = "ExpectingATEXT"
	// ReasonKindExpectingCTEXT identifies the ExpectingCTEXT reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\ExpectingCTEXT.
	ReasonKindExpectingCTEXT ReasonKind = "ExpectingCTEXT"
	// ReasonKindExpectingDTEXT identifies the ExpectingDTEXT reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\ExpectingDTEXT.
	ReasonKindExpectingDTEXT ReasonKind = "ExpectingDTEXT"
	// ReasonKindExpectingDomainLiteralClose identifies the ExpectingDomainLiteralClose reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\ExpectingDomainLiteralClose.
	ReasonKindExpectingDomainLiteralClose ReasonKind = "ExpectingDomainLiteralClose"
	// ReasonKindLabelTooLong identifies the LabelTooLong reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\LabelTooLong.
	ReasonKindLabelTooLong ReasonKind = "LabelTooLong"
	// ReasonKindLocalOrReservedDomain identifies the LocalOrReservedDomain reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\LocalOrReservedDomain.
	ReasonKindLocalOrReservedDomain ReasonKind = "LocalOrReservedDomain"
	// ReasonKindNoDNSRecord identifies the NoDNSRecord reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\NoDNSRecord.
	ReasonKindNoDNSRecord ReasonKind = "NoDNSRecord"
	// ReasonKindNoDomainPart identifies the NoDomainPart reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\NoDomainPart.
	ReasonKindNoDomainPart ReasonKind = "NoDomainPart"
	// ReasonKindNoLocalPart identifies the NoLocalPart reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\NoLocalPart.
	ReasonKindNoLocalPart ReasonKind = "NoLocalPart"
	// ReasonKindRFCWarnings identifies the RFCWarnings reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\RFCWarnings.
	ReasonKindRFCWarnings ReasonKind = "RFCWarnings"
	// ReasonKindSpoofEmail identifies the SpoofEmail reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\SpoofEmail.
	ReasonKindSpoofEmail ReasonKind = "SpoofEmail"
	// ReasonKindUnOpenedComment identifies the UnOpenedComment reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\UnOpenedComment.
	ReasonKindUnOpenedComment ReasonKind = "UnOpenedComment"
	// ReasonKindUnableToGetDNSRecord identifies the UnableToGetDNSRecord reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\UnableToGetDNSRecord.
	ReasonKindUnableToGetDNSRecord ReasonKind = "UnableToGetDNSRecord"
	// ReasonKindUnclosedComment identifies the UnclosedComment reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\UnclosedComment.
	ReasonKindUnclosedComment ReasonKind = "UnclosedComment"
	// ReasonKindUnclosedQuotedString identifies the UnclosedQuotedString reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\UnclosedQuotedString.
	ReasonKindUnclosedQuotedString ReasonKind = "UnclosedQuotedString"
	// ReasonKindUnusualElements identifies the UnusualElements reason.
	// PHP equivalent: Egulias\EmailValidator\Result\Reason\UnusualElements.
	ReasonKindUnusualElements ReasonKind = "UnusualElements"
	// ReasonKindInputTooLong identifies the InputTooLong reason.
	ReasonKindInputTooLong ReasonKind = "InputTooLong"
	// ReasonKindCommentDepthExceeded identifies the CommentDepthExceeded reason.
	ReasonKindCommentDepthExceeded ReasonKind = "CommentDepthExceeded"
)

// ReasonCode is the numeric code from a PHP reason. Different reason kinds can share a code.
// PHP equivalent: Egulias\EmailValidator\Result\Reason\Reason::code.
type ReasonCode int

// Reason describes why a validation failed.
// PHP equivalent: Egulias\EmailValidator\Result\Reason\Reason.
type Reason struct {
	// Kind identifies the failure independently of its numeric code.
	Kind ReasonKind
	// Code is the PHP-compatible numeric reason code.
	Code ReasonCode
	// Description is the upstream diagnostic text and may include raw input.
	Description string
	// Detail is optional strategy-specific context for private diagnostics.
	Detail string
}

var reasonDefinitions = map[ReasonKind]struct {
	code        ReasonCode
	description string
}{
	ReasonKindAtextAfterCFWS:              {133, "ATEXT found after CFWS"},
	ReasonKindCRLFAtTheEnd:                {149, "CRLF at the end"},
	ReasonKindCRLFX2:                      {148, "CR  LF tokens found twice"},
	ReasonKindCRNoLF:                      {150, "Missing LF after CR"},
	ReasonKindCharNotAllowed:              {1, "Character not allowed"},
	ReasonKindCommaInDomain:               {200, "Comma ',' is not allowed in domain part"},
	ReasonKindCommentsInIDRight:           {400, "Comments are not allowed in IDRight for message-id"},
	ReasonKindConsecutiveAt:               {128, "@ found after another @"},
	ReasonKindConsecutiveDot:              {132, "Concecutive DOT found"},
	ReasonKindDomainAcceptsNoMail:         {154, "Domain accepts no mail (Null MX, RFC7505)"},
	ReasonKindDomainHyphened:              {144, "S_HYPHEN found in domain"},
	ReasonKindDomainTooLong:               {244, "Domain is longer than 253 characters"},
	ReasonKindDotAtEnd:                    {142, "Dot at the end"},
	ReasonKindDotAtStart:                  {141, "Starts with a DOT"},
	ReasonKindEmptyReason:                 {0, "Empty reason"},
	ReasonKindExceptionFound:              {999, ""},
	ReasonKindExpectingATEXT:              {137, "Expecting ATEXT (Printable US-ASCII). Extended: "},
	ReasonKindExpectingCTEXT:              {139, "Expecting CTEXT"},
	ReasonKindExpectingDTEXT:              {129, "Expecting DTEXT"},
	ReasonKindExpectingDomainLiteralClose: {137, "Closing bracket ']' for domain literal not found"},
	ReasonKindLabelTooLong:                {245, "Domain \"label\" is longer than 63 characters"},
	ReasonKindLocalOrReservedDomain:       {153, "Local, mDNS or reserved domain (RFC2606, RFC6762)"},
	ReasonKindNoDNSRecord:                 {5, "No MX or A DNS record was found for this email"},
	ReasonKindNoDomainPart:                {131, "No domain part found"},
	ReasonKindNoLocalPart:                 {130, "No local part"},
	ReasonKindRFCWarnings:                 {997, "Warnings found after validating"},
	ReasonKindSpoofEmail:                  {298, "The email contains mixed UTF8 chars that makes it suspicious"},
	ReasonKindUnOpenedComment:             {152, "Missing opening comment parentheses - https://tools.ietf.org/html/rfc5322#section-3.2.2"},
	ReasonKindUnableToGetDNSRecord:        {3, "Unable to get DNS records for the host"},
	ReasonKindUnclosedComment:             {146, "No closing comment token found"},
	ReasonKindUnclosedQuotedString:        {145, "Unclosed quoted string"},
	ReasonKindUnusualElements:             {201, "Unusual element found, wourld render invalid in majority of cases. Element found: "},
	ReasonKindInputTooLong:                {999, "Input exceeds the configured byte limit"},
	ReasonKindCommentDepthExceeded:        {999, "Comment exceeds the configured nesting limit"},
}

func newReason(kind ReasonKind, detail string) Reason {
	definition := reasonDefinitions[kind]
	description := definition.description
	switch kind {
	case ReasonKindExpectingATEXT, ReasonKindUnusualElements, ReasonKindExceptionFound:
		description += detail
	}
	return Reason{Kind: kind, Code: definition.code, Description: description, Detail: detail}
}
