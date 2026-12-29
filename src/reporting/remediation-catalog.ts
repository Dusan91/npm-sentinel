export interface RemediationEntry { readonly ruleId: string; readonly title: string; readonly guidance: string; }
import { REPORT_RULE_REGISTRY } from './rule-registry.js';
const entries: readonly (readonly [string, string])[] = [
 ['NPM-001','Review the lifecycle command and package source. This syntactic indicator does not establish that a request occurred.'],
 ['NPM-002','Review the lifecycle command and package source. This syntactic indicator does not establish that a request occurred.'],
 ['JS-001','Inspect the reported call and surrounding source in a trusted review environment; the finding is heuristic.'],
 ['JS-002','Inspect the reported construction and its inputs; the finding does not establish execution.'],
 ['OBF-001','Review the string in context and determine whether it represents ordinary data or encoded content; do not execute decoded material.'],
 ['OBF-002','Review the escaped string and its intended value; hex escapes can be legitimate representation syntax.'],
 ['OBF-003','Review the escaped string and intended characters; Unicode escapes alone do not establish concealment.'],
 ['OBF-004','Review the bounded string and its source context; if decoding is needed, inspect it as text only and do not execute it.'],
 ['OBF-005','Review the decoding call and data source; decoding syntax alone does not establish execution or malicious behavior.'],
 ['OBF-006','Review the arguments and resulting character construction in context; the API has legitimate uses.'],
 ['OBF-007','Review the concatenated expression and determine whether it is ordinary generated text or an encoded construction.'],
 ['OBF-008','Review the reported encoded content and dynamic-execution expression together; no runtime execution is inferred.'],
 ['DEP-001','Consider a reviewed, intentional version policy and lockfile controls; do not update automatically.'],
 ['DEP-002','Review whether a mutable tag is intentional and ensure changes are reviewed and recorded.'],
 ['DEP-003','Review the repository, revision pinning, and provenance through trusted organizational processes.'],
 ['DEP-004','Review the archive origin and integrity metadata using an independently trusted process.'],
 ['DEP-005','Review the explicitly declared local source and deployment assumptions.'],
 ['DEP-006','Verify the intended package identity through trusted documentation; similarity is not intent evidence.'],
 ['DEP-007','Review the lockfile and source type; integrity metadata is not expected for every source.'],
 ['DEP-008','Compare the resolved host with an explicitly approved organizational policy.'],
 ['INT-001','Recheck the selected artifact and expected metadata through an independent trusted channel; a mismatch does not identify its cause.'],
 ['INT-002','Review the exact metadata source and token syntax. Do not downgrade to a weaker digest.'],
 ['INT-003','Prefer supported strong digest metadata from an independently trusted source.'],
 ['INT-004','Review the source and use only explicitly supported metadata semantics.'],
 ['INT-005','Identify the independent metadata sources and resolve the disagreement through trusted provenance.'],
 ['INT-006','Confirm that the supplied file is the intended artifact and inspect its expected size through trusted records.'],
 ['SCT-001','Review the explicit registry policy and observed source identity; no registry ownership or precedence is inferred.'],
 ['SCT-002','Compare the observed and trusted identities using trusted package records; name similarity alone is insufficient.'],
 ['SCT-003','Review the exact lifecycle script and command indicator; network activity was not observed.'],
 ['SCT-004','Review the declared script-to-file association and source; the association is unverified and execution is not inferred.'],
 ['SCT-005','Review the combined same-expression indicator and surrounding source; do not infer runtime behavior.'],
 ['SCT-006','Revalidate artifact bytes and expected metadata; a mismatch does not establish malicious modification.'],
 ['SCT-007','Review each independent provenance indicator and its declared or reachable scope.'],
 ['SCT-008','Review the supporting base findings and attribution limits; correlation is heuristic.'],
];
// Rule metadata comes from the detector definitions; the catalog owns guidance only.
export const REMEDIATION_CATALOG: Readonly<Record<string, RemediationEntry>> = Object.freeze(Object.fromEntries(entries.map(([ruleId, guidance]) => {
  const definition = REPORT_RULE_REGISTRY[ruleId];
  if (definition === undefined) throw new Error(`Remediation references unknown rule ${ruleId}.`);
  return [ruleId, Object.freeze({ ruleId, title: definition.name, guidance })];
})));
