from entity_references import normalize_entity_references
from fact_attributes import normalize_fact_attributes
from forced_output_contract import validate_forced_output


def normalize_and_validate(output, five_source, *, strict_evidence, audit):
    output, normalization = normalize_entity_references(output, five_source)
    audit("entity-reference-normalization.json", normalization)
    output, fact_normalization = normalize_fact_attributes(output, five_source)
    audit("fact-attribute-normalization.json", fact_normalization)
    warnings = validate_normalized(output, five_source, strict_evidence=strict_evidence)
    return output, warnings, normalization, fact_normalization

def validate_normalized(output, five_source, *, strict_evidence):
    warnings = validate_forced_output(output, five_source)
    if strict_evidence:
        mismatch = next((warning for warning in warnings if " value does not match input: " in warning), None)
        if mismatch:
            raise ValueError(mismatch)
    return warnings
