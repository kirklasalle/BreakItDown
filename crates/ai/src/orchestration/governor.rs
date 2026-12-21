//! Bounded refinement, cost/token budget, consent, and stuck-loop governance.

use breakitdown_engine::orchestration_schema::{ConsentRoundPolicy, RefinementBudgetPolicy, RoundObservation, StopDecision};
use breakitdown_evidence::{canonical_json, sha256_hex};
use breakitdown_verifier::VerificationGrade;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;

const MAX_HASH_FILES: usize = 512;
const MAX_HASH_FILE_BYTES: u64 = 4 * 1024 * 1024;
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", ".next", ".turbo", "__pycache__", ".venv"];

fn usd_to_millicents(usd: f64) -> Option<u64> {
    if !usd.is_finite() || usd < 0.0 {
        return None;
    }
    if usd == 0.0 {
        return Some(0);
    }
    Some((usd * 100_000.0).round() as u64)
}

/// Compute a deterministic failure signature `fs_<16 hex>` for stuck-loop oscillation detection.
pub fn failure_signature(grade: VerificationGrade, failed_case_ids: &[String], diffs_summary: &str) -> String {
    let mut ids: Vec<&str> = failed_case_ids.iter().map(String::as_str).collect();
    ids.sort_unstable();
    ids.dedup();
    let payload = json!({
        "grade": grade.as_str(),
        "failed_cases": ids,
        "diffs_summary": diffs_summary.trim(),
    });
    let digest = sha256_hex(canonical_json(&payload).as_bytes());
    format!("fs_{}", digest.get(..16).unwrap_or(&digest))
}

/// Compute a deterministic content hash `ws_<16 hex>` of a generated workspace directory (`app/`).
pub fn hash_app_tree(dir: &Path) -> String {
    if !dir.is_dir() {
        return "ws_missing".to_string();
    }
    let mut files: Vec<(String, String)> = Vec::new();
    collect_file_hashes(dir, dir, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let digest = sha256_hex(canonical_json(&json!(files)).as_bytes());
    format!("ws_{}", digest.get(..16).unwrap_or(&digest))
}

fn collect_file_hashes(root: &Path, current: &Path, out: &mut Vec<(String, String)>) {
    if out.len() >= MAX_HASH_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(current) else {
        return;
    };
    let mut children: Vec<_> = entries.flatten().collect();
    children.sort_by_key(|e| e.file_name());
    for entry in children {
        if out.len() >= MAX_HASH_FILES {
            break;
        }
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            collect_file_hashes(root, &path, out);
        } else if ft.is_file() {
            let Ok(meta) = entry.metadata() else { continue };
            if meta.len() > MAX_HASH_FILE_BYTES {
                let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
                out.push((rel, format!("oversize:{}", meta.len())));
                continue;
            }
            if let Ok(bytes) = std::fs::read(&path) {
                let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
                out.push((rel, sha256_hex(&bytes)));
            }
        }
    }
}

/// Deterministic governor enforcing round, cost, token, consent, plateau, and stuck-loop stops.
pub struct RefinementGovernor {
    policy: RefinementBudgetPolicy,
}

impl RefinementGovernor {
    pub fn new(policy: RefinementBudgetPolicy) -> Self {
        Self { policy }
    }

    pub fn policy(&self) -> &RefinementBudgetPolicy {
        &self.policy
    }

    /// Check whether the pipeline may enter `next_round` given prior observations.
    pub fn check_pre_round(&self, next_round: u32, observations: &[RoundObservation]) -> StopDecision {
        if next_round > self.policy.max_rounds {
            return StopDecision::MaxRoundsReached {
                max_rounds: self.policy.max_rounds,
                reason: format!("Reached max_rounds ({}) before starting round {next_round}.", self.policy.max_rounds),
            };
        }
        if next_round > 1 {
            if self.policy.consent_policy == ConsentRoundPolicy::RefuseAdditional {
                return StopDecision::ConsentRefused { reason: "Consent policy refuses additional refinement rounds.".into() };
            }
            if let Some(last) = observations.last() {
                if last.consent_granted == Some(false) {
                    return StopDecision::ConsentRefused { reason: format!("Consent was refused after round {}.", last.round) };
                }
                if self.policy.consent_policy == ConsentRoundPolicy::AskEachRound && last.consent_granted != Some(true) {
                    return StopDecision::ConsentRefused { reason: format!("Consent is required before starting round {} (AskEachRound).", next_round) };
                }
            }
        }
        if let Some(limit_tokens) = self.policy.max_total_tokens {
            let used: u64 = observations.iter().map(|o| o.tokens_used).fold(0, u64::saturating_add);
            if used >= limit_tokens {
                return StopDecision::TokenBudgetExhausted {
                    used_tokens: used,
                    limit_tokens,
                    reason: format!("Token budget exhausted ({used} >= {limit_tokens})."),
                };
            }
        }
        if let Some(limit_usd) = self.policy.max_total_cost_usd {
            let Some(limit_mc) = usd_to_millicents(limit_usd) else {
                return StopDecision::CostBudgetExhausted {
                    spent_millicents: u64::MAX,
                    limit_millicents: 0,
                    reason: "Invalid non-finite or negative max_total_cost_usd; halting fail-closed.".into(),
                };
            };
            let mut spent_mc = 0u64;
            for o in observations {
                if let Some(c) = o.cost_usd {
                    let Some(mc) = usd_to_millicents(c) else {
                        return StopDecision::CostBudgetExhausted {
                            spent_millicents: u64::MAX,
                            limit_millicents: limit_mc,
                            reason: format!("Round {} reported non-finite or negative cost; halting fail-closed.", o.round),
                        };
                    };
                    spent_mc = spent_mc.saturating_add(mc);
                }
            }
            if spent_mc >= limit_mc {
                return StopDecision::CostBudgetExhausted {
                    spent_millicents: spent_mc,
                    limit_millicents: limit_mc,
                    reason: format!("Cost budget exhausted (${:.4} >= ${:.4}).", spent_mc as f64 / 100_000.0, limit_mc as f64 / 100_000.0),
                };
            }
        }
        StopDecision::Continue
    }

    /// Evaluate a completed round `obs` alongside all `prior` observations.
    pub fn evaluate_after_round(&self, obs: &RoundObservation, prior: &[RoundObservation]) -> StopDecision {
        // 1. Honest oracle convergence gate.
        if obs.grade == VerificationGrade::VerifiedPass {
            return if obs.oracle_verified {
                StopDecision::ConvergedVerifiedPass { reason: format!("Round {} achieved VerifiedPass from an active differential oracle.", obs.round) }
            } else {
                StopDecision::HaltedUnverifiedOracle { reason: format!("Round {} claimed VerifiedPass without an active oracle; halting honestly.", obs.round) }
            };
        }

        if obs.grade == VerificationGrade::Unverified && !obs.oracle_verified {
            return StopDecision::HaltedUnverifiedOracle { reason: format!("Round {} has no active differential oracle; cannot refine blindly.", obs.round) };
        }

        // 2. Explicit consent refusal / AskEachRound enforcement.
        if obs.consent_granted == Some(false) {
            return StopDecision::ConsentRefused { reason: format!("Consent refused for further refinement after round {}.", obs.round) };
        }
        if self.policy.consent_policy == ConsentRoundPolicy::AskEachRound && obs.consent_granted != Some(true) {
            return StopDecision::ConsentRefused { reason: format!("Consent is required after round {} (AskEachRound).", obs.round) };
        }

        // 3. Per-round cost cap (fail closed on non-finite/negative cost).
        if let (Some(round_usd), Some(limit_usd)) = (obs.cost_usd, self.policy.max_round_cost_usd) {
            let (Some(round_mc), Some(limit_mc)) = (usd_to_millicents(round_usd), usd_to_millicents(limit_usd)) else {
                return StopDecision::RoundCostExceeded {
                    round_millicents: u64::MAX,
                    limit_millicents: 0,
                    reason: format!("Round {} reported invalid cost ({round_usd}); halting fail-closed.", obs.round),
                };
            };
            if round_mc > limit_mc {
                return StopDecision::RoundCostExceeded {
                    round_millicents: round_mc,
                    limit_millicents: limit_mc,
                    reason: format!("Round {} exceeded per-round cost cap (${:.4} > ${:.4}).", obs.round, round_usd, limit_usd),
                };
            }
        }

        // 4. Total cost cap (fail closed on non-finite/negative cost).
        if let Some(limit_usd) = self.policy.max_total_cost_usd {
            let Some(limit_mc) = usd_to_millicents(limit_usd) else {
                return StopDecision::CostBudgetExhausted {
                    spent_millicents: u64::MAX,
                    limit_millicents: 0,
                    reason: "Invalid non-finite or negative max_total_cost_usd; halting fail-closed.".into(),
                };
            };
            let mut spent_mc = 0u64;
            for o in prior.iter().chain(std::iter::once(obs)) {
                if let Some(c) = o.cost_usd {
                    let Some(mc) = usd_to_millicents(c) else {
                        return StopDecision::CostBudgetExhausted {
                            spent_millicents: u64::MAX,
                            limit_millicents: limit_mc,
                            reason: format!("Round {} reported invalid cost; halting fail-closed.", o.round),
                        };
                    };
                    spent_mc = spent_mc.saturating_add(mc);
                }
            }
            if spent_mc >= limit_mc {
                return StopDecision::CostBudgetExhausted {
                    spent_millicents: spent_mc,
                    limit_millicents: limit_mc,
                    reason: format!("Total cost budget exhausted (${:.4} >= ${:.4}).", spent_mc as f64 / 100_000.0, limit_mc as f64 / 100_000.0),
                };
            }
        }

        // 5. Total token cap.
        if let Some(limit_tokens) = self.policy.max_total_tokens {
            let used = prior.iter().chain(std::iter::once(obs)).map(|o| o.tokens_used).fold(0u64, u64::saturating_add);
            if used >= limit_tokens {
                return StopDecision::TokenBudgetExhausted {
                    used_tokens: used,
                    limit_tokens,
                    reason: format!("Total token budget exhausted ({used} >= {limit_tokens})."),
                };
            }
        }

        // 6. Repeated failure signatures (catches both consecutive repeats and A -> B -> A oscillations).
        if self.policy.max_repeated_failures > 0 && !obs.failure_signature.is_empty() {
            let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
            for o in prior.iter().chain(std::iter::once(obs)) {
                if !o.failure_signature.is_empty() {
                    *counts.entry(o.failure_signature.as_str()).or_insert(0) += 1;
                }
            }
            if let Some(&count) = counts.get(obs.failure_signature.as_str())
                && count >= self.policy.max_repeated_failures
            {
                return StopDecision::StuckRepeatedFailures {
                    signature: obs.failure_signature.clone(),
                    count,
                    reason: format!("Failure signature '{}' recurred {count} times (limit {}).", obs.failure_signature, self.policy.max_repeated_failures),
                };
            }
        }

        // 7. No workspace edits across consecutive rounds.
        if self.policy.max_no_edit_rounds > 0 && !obs.workspace_hash.is_empty() {
            let mut streak = 0u32;
            let mut prev_hash = obs.workspace_hash.as_str();
            for o in prior.iter().rev() {
                if o.workspace_hash == prev_hash {
                    streak += 1;
                    prev_hash = o.workspace_hash.as_str();
                } else {
                    break;
                }
            }
            if streak >= self.policy.max_no_edit_rounds {
                return StopDecision::StuckNoWorkspaceEdits {
                    rounds: streak,
                    reason: format!("Workspace hash '{}' unchanged for {streak} consecutive refinement rounds.", obs.workspace_hash),
                };
            }
        }

        // 8. Score plateau detection (ignore NaN/infinite scores and clamp min_score_delta >= 0).
        if self.policy.plateau_rounds > 0
            && let Some(cur_score) = obs.score.filter(|s| s.is_finite())
        {
            let min_delta = if self.policy.min_score_delta.is_finite() { self.policy.min_score_delta.max(0.0) } else { 0.0 };
            let mut best_prior: Option<f64> = None;
            let mut plateau_streak = 0u32;
            for o in prior.iter().chain(std::iter::once(obs)) {
                if let Some(s) = o.score.filter(|v| v.is_finite()) {
                    match best_prior {
                        None => best_prior = Some(s),
                        Some(best) => {
                            if s - best >= min_delta {
                                best_prior = Some(s);
                                plateau_streak = 0;
                            } else {
                                plateau_streak += 1;
                            }
                        }
                    }
                }
            }
            if plateau_streak >= self.policy.plateau_rounds {
                return StopDecision::StuckScorePlateau {
                    rounds: plateau_streak,
                    reason: format!("Verification score plateaued at {cur_score:.2} for {plateau_streak} rounds (min delta {min_delta:.2})."),
                };
            }
        }

        // 9. Round ceiling.
        if obs.round >= self.policy.max_rounds {
            return StopDecision::MaxRoundsReached {
                max_rounds: self.policy.max_rounds,
                reason: format!("Reached max_rounds ({}) at round {}.", self.policy.max_rounds, obs.round),
            };
        }

        StopDecision::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(round: u32, cost_usd: Option<f64>, consent_granted: Option<bool>) -> RoundObservation {
        RoundObservation {
            round,
            grade: VerificationGrade::VerifiedFail,
            score: Some(50.0),
            oracle_verified: true,
            tokens_used: 100,
            cost_usd,
            failure_signature: "fs_0000000000000001".into(),
            workspace_hash: format!("ws_{round:016x}"),
            consent_granted,
        }
    }

    #[test]
    fn ask_each_round_requires_consent_on_round_two_and_non_finite_cost_fails_closed() {
        let policy =
            RefinementBudgetPolicy { consent_policy: ConsentRoundPolicy::AskEachRound, max_rounds: 4, max_total_cost_usd: Some(10.0), ..Default::default() };
        let gov = RefinementGovernor::new(policy);

        assert!(matches!(gov.check_pre_round(2, &[obs(1, Some(0.5), None)]), StopDecision::ConsentRefused { .. }));
        assert!(matches!(gov.check_pre_round(2, &[obs(1, Some(0.5), Some(true))]), StopDecision::Continue));

        for bad in [f64::NAN, f64::INFINITY, -1.0] {
            assert!(
                matches!(gov.check_pre_round(2, &[obs(1, Some(bad), Some(true))]), StopDecision::CostBudgetExhausted { .. }),
                "cost {bad} must fail closed"
            );
        }
    }
}
