def evaluate_revalidation(*, occurrence_count:int, baseline:int, coverage_statuses:list[str], engine_failures:list[str])->str:
    if occurrence_count>baseline: return "detected"
    complete=bool(coverage_statuses) and not engine_failures and all(x=="completed" for x in coverage_statuses)
    return "passed" if complete else "inconclusive"
