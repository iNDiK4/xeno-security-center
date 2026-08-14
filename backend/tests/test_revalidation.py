from app.services.revalidation import evaluate_revalidation

def test_revalidation_passes_only_with_complete_coverage_and_no_redetection():
    assert evaluate_revalidation(occurrence_count=2,baseline=2,coverage_statuses=["completed","completed"],engine_failures=[])=="passed"

def test_revalidation_is_inconclusive_on_failed_or_skipped_engine():
    assert evaluate_revalidation(occurrence_count=2,baseline=2,coverage_statuses=["completed","failed"],engine_failures=["greenbone"])=="inconclusive"
    assert evaluate_revalidation(occurrence_count=2,baseline=2,coverage_statuses=["completed","skipped"],engine_failures=[])=="inconclusive"

def test_revalidation_detects_same_canonical_finding_again():
    assert evaluate_revalidation(occurrence_count=3,baseline=2,coverage_statuses=["completed"],engine_failures=[])=="detected"
