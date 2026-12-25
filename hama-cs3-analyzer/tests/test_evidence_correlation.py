import unittest
from analyzer.evidence_correlation import correlate_findings, create_evidence_review, review_evidence
from analyzer.universal_analysis import CanonicalFinding, Evidence, EvidenceConfidence, EvidenceKind

def ev(locator, kind=EvidenceKind.NETWORK_REQUEST, confidence=EvidenceConfidence.INFERRED):
    return Evidence("har-import", locator, confidence, kind=kind)

class EvidenceCorrelationTests(unittest.TestCase):
    def test_pairs_only_shared_capture_entry(self):
        req = CanonicalFinding("network.request", "captured_request", "https", "GET", "/v1/items", (ev("entry:0:request"),), {"capture_format": "HAR-1.2", "entry_index": 0})
        res = CanonicalFinding("network.response", "captured_response", "https", evidence=(ev("entry:0:response", EvidenceKind.NETWORK_RESPONSE),), attributes={"capture_format": "HAR-1.2", "entry_index": 0})
        item = correlate_findings([req, res])[0]
        self.assertEqual("MATCHED", item["correlation_status"])
        self.assertEqual("INFERRED", item["requests"][0]["confidence"])
        self.assertFalse(item["runtime_authorized"])
    def test_no_provenance_means_no_correlation(self):
        a = CanonicalFinding("network.request", "get", "https", "GET", "/items", (ev("a"),), {})
        b = CanonicalFinding("network.response", "response", "https", evidence=(ev("b", EvidenceKind.NETWORK_RESPONSE),), attributes={})
        self.assertEqual([], correlate_findings([a, b]))
    def test_different_entries_remain_separate(self):
        a = CanonicalFinding("network.request", "get", "https", "GET", "/items", (ev("entry:0"),), {"capture_format": "HAR-1.2", "entry_index": 0})
        b = CanonicalFinding("network.response", "response", "https", evidence=(ev("entry:1", EvidenceKind.NETWORK_RESPONSE),), attributes={"capture_format": "HAR-1.2", "entry_index": 1})
        self.assertEqual(2, len(correlate_findings([a, b])))
    def test_accept_creates_separate_verified_evidence(self):
        original = ev("entry:0")
        review = create_evidence_review(original, decision="ACCEPT", reviewer="reviewer-1", rationale="Compared against an independently reviewed fixture.", reference="review-record:42")
        verified = review_evidence(original, review)
        self.assertIs(original.confidence, EvidenceConfidence.INFERRED)
        self.assertIs(verified.confidence, EvidenceConfidence.CONFIRMED)
        self.assertIs(verified.kind, EvidenceKind.MANUAL_VERIFIED)
    def test_reject_and_incomplete_review_fail_closed(self):
        original = ev("entry:0")
        rejected = create_evidence_review(original, decision="REJECT", reviewer="reviewer-1", rationale="Source could not be authenticated.", reference="review-record:43")
        with self.assertRaisesRegex(ValueError, "rejected"):
            review_evidence(original, rejected)
        with self.assertRaisesRegex(ValueError, "required"):
            create_evidence_review(original, decision="ACCEPT", reviewer="", rationale="valid rationale", reference="record")

if __name__ == "__main__":
    unittest.main()