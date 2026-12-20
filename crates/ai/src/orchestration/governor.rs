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

fn usd_to_millicents(usd: f64) -> u64 {
    if !usd.is_finite() || usd <= 0.0 {
        return 0;
    }
    (usd * 100_000.0).round() as u64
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
            if let Some(last) = observations.last()
                && last.consent_granted == Some(false)
            {
                return StopDecision::ConsentRefused { reason: format!("Consent was refused after round {}.", last.round) };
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
            let spent_mc: u64 = observations.iter().filter_map(|o| o.cost_usd).map(usd_to_millicents).fold(0, u64::saturating_add);
            let limit_mc = usd_to_millicents(limit_usd);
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

        // 2. Explicit consent refusal.
        if obs.consent_granted == Some(false) {
            return StopDecision::ConsentRefused { reason: format!("Consent refused for further refinement after round {}.", obs.round) };
        }

        // 3. Per-round cost cap.
        if let (Some(round_usd), Some(limit_usd)) = (obs.cost_usd, self.policy.max_round_cost_usd) {
            let round_mc = usd_to_millicents(round_usd);
            let limit_mc = usd_to_millicents(limit_usd);
            if round_mc > limit_mc {
                return StopDecision::RoundCostExceeded {
                    round_millicents: round_mc,
                    limit_millicents: limit_mc,
                    reason: format!("Round {} exceeded per-round cost cap (${:.4} > ${:.4}).", obs.round, round_usd, limit_usd),
                };
            }
        }

        // 4. Total cost cap.
        if let Some(limit_usd) = self.policy.max_total_cost_usd {
            let spent_mc = prior.iter().chain(std::iter::once(obs)).filter_map(|o| o.cost_usd).map(usd_to_millicents).fold(0u64, u64::saturating_add);
            let limit_mc = usd_to_millicents(limit_usd);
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

        // 8. Score plateau detection.
        if self.policy.plateau_rounds > 0
            && let Some(cur_score) = obs.score
        {
            let mut best_prior: Option<f64> = None;
            let mut plateau_streak = 0u32;
            for o in prior.iter().chain(std::iter::once(obs)) {
                if let Some(s) = o.score {
                    match best_prior {
                        None => best_prior = Some(s),
                        Some(best) => {
                            if s - best >= self.policy.min_score_delta {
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
                    reason: format!(
                        "Verification score plateaued at {cur_score:.2} for {plateau_streak} rounds (min delta {:.2}).",
                        self.policy.min_score_delta
                    ),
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
