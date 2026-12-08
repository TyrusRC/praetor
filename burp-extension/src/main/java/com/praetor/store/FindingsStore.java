package com.praetor.store;

import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Thread-safe in-memory store for pentest findings/notes.
 */
public class FindingsStore {

    /** CWE → remediation guidance. Single source of truth shared with the UI tab. */
    public static final Map<String, String> REMEDIATION = Map.ofEntries(
        Map.entry("CWE-89", "Use parameterized queries or prepared statements. Never concatenate user input into SQL."),
        Map.entry("CWE-79", "Encode output according to context (HTML, JS, URL). Use Content-Security-Policy header."),
        Map.entry("CWE-22", "Validate and sanitize file paths. Use allowlists for permitted files."),
        Map.entry("CWE-78", "Avoid system commands with user input. Use safe APIs instead of shell execution."),
        Map.entry("CWE-918", "Validate and restrict URLs. Block internal/private IP ranges."),
        Map.entry("CWE-611", "Disable external entity processing in XML parsers."),
        Map.entry("CWE-639", "Implement proper authorization checks. Verify object ownership on every request."),
        Map.entry("CWE-200", "Disable debug mode and verbose error messages in production."),
        Map.entry("CWE-1336", "Never pass user input directly to template engines. Use sandboxed rendering.")
    );

    /** Vuln types that require reproductions[] with >= 3 verified proxy-history entries (Rule 10a). */
    public static final Set<String> TIMING_BLIND_TYPES = Set.of(
        "sqli_blind", "sqli_time", "ssrf_blind", "race_condition",
        "request_smuggling", "ssti_blind", "command_injection_blind", "xxe_blind"
    );

    /** Vuln types that are non-reportable on their own (per hunting.md NEVER SUBMIT list).
     *  cors_no_credentials covers ONLY non-credentialed CORS reflection. The
     *  exploitable credentialed-wildcard case (cors_credentialed_wildcard) is
     *  NOT in this list — it's a reportable HIGH. */
    public static final Set<String> NEVER_SUBMIT_TYPES = Set.of(
        "missing_security_header", "missing_csp", "missing_hsts", "missing_x_frame_options",
        "cookie_without_secure", "cookie_without_httponly",
        "clickjacking_no_state_change", "self_xss",
        "csrf_logout", "csrf_no_state_change",
        "open_redirect_no_chain", "mixed_content",
        "stack_trace_disclosure",
        "username_enumeration_signup", "missing_referrer_policy",
        "spf_dmarc_dkim", "content_spoofing_no_xss",
        "host_header_no_cache_poison", "cors_no_credentials",
        "ssl_tls_config", "version_disclosure",
        "text_injection", "idn_homograph",
        "missing_autocomplete_off", "options_method_enabled",
        // Canonical Python spellings (tools/_vuln_class.canonical) for the SAME
        // unconditional classes above — findings arrive tagged in these, so the
        // human spellings alone let a canonical-spelled never-submit slip past
        // this backstop. Conditional classes (cors_no_creds / options_method /
        // clickjacking / host_header_no_cache) are DELIBERATELY excluded — they
        // are reportable when chained, and the Python layer owns that decision.
        "missing_headers", "cookie_flags", "csrf_non_state_changing",
        "stack_trace", "user_enumeration", "email_enumeration",
        "referrer_policy", "spf", "dmarc", "content_spoofing",
        "ssl_config", "autocomplete"
    );

    /** Conditional NEVER SUBMIT — informational. These vuln types were
     *  previously in NEVER_SUBMIT_TYPES (hard-rejected) but are now allowed
     *  through the Java handler so the Python advisor can decide based on
     *  chain_with[] and endpoint context. Listed here for cross-reference;
     *  the set is not consulted by isNeverSubmit(). */
    public static final Set<String> CONDITIONAL_NEVER_SUBMIT_TYPES = Set.of(
        "tabnabbing", "rate_limit_absent_non_sensitive", "rate_limit_missing"
    );

    /** Title substrings that map to NEVER SUBMIT regardless of vuln_type. */
    public static final List<String> NEVER_SUBMIT_TITLE_PHRASES = List.of(
        "missing security header", "missing csp", "missing hsts",
        "x-frame-options", "clickjacking", "self-xss", "self xss",
        "csrf on logout", "csrf logout", "open redirect (no chain",
        "mixed content", "stack trace disclosure", "username enumeration",
        "referrer-policy", "referrer policy", "spf record", "dmarc",
        "options method", "autocomplete=off",
        "version disclosure"
    );

    /** Cap on retained findings. Bounded so a runaway test loop can't grow
     *  the in-memory list past tens of MB. Drop the oldest when over. */
    public static final int MAX_FINDINGS = 10_000;

    private final List<Map<String, Object>> findings = new ArrayList<>();
    private final AtomicInteger idCounter = new AtomicInteger(0);

    /** Fired after any mutation (add / setStatus / removeById / loadFromJson).
     *  The extension wires this to persist the store into the Burp project so
     *  findings + status survive a Burp reopen. Default no-op keeps the store
     *  usable (and unit-testable) without a persistence backend. */
    private volatile Runnable changeListener = () -> {};

    public void setChangeListener(Runnable listener) {
        this.changeListener = listener != null ? listener : () -> {};
    }

    private void notifyChange() {
        try {
            changeListener.run();
        } catch (Exception e) {
            // Persistence is best-effort; never let it break a store mutation.
            // Log via stderr so a swallowed project-save failure stops being
            // completely silent (the extension has no MontoyaApi field here;
            // Burp forwards stderr to its extension output pane).
            System.err.println("[Praetor] FindingsStore persistence failed: " + e);
            e.printStackTrace(System.err);
        }
    }

    public Map<String, Object> add(String title, String description, String severity,
                                    String endpoint, String evidenceText) {
        return addFull(title, description, severity, endpoint, evidenceText,
                       null, null, null, null);
    }

    public synchronized Map<String, Object> addFull(String title, String description, String severity,
                                        String endpoint, String evidenceText,
                                        String vulnType,
                                        Map<String, Object> evidence,
                                        List<Map<String, Object>> reproductions,
                                        List<String> chainWith) {
        Map<String, Object> finding = new LinkedHashMap<>();
        finding.put("id", idCounter.incrementAndGet());
        finding.put("title", title);
        finding.put("description", description);
        if (severity != null && "INFO".equalsIgnoreCase(severity)) {
            throw new IllegalArgumentException("INFO severity rejected — the scale starts at LOW (Rule 14a)");
        }
        finding.put("severity", severity != null ? severity : "LOW");
        finding.put("endpoint", endpoint != null ? endpoint : "");
        finding.put("evidence", evidenceText != null ? evidenceText : "");
        finding.put("vuln_type", vulnType != null ? vulnType : "");
        finding.put("status", "open");
        if (evidence != null) finding.put("evidence_refs", new LinkedHashMap<>(evidence));
        if (reproductions != null) finding.put("reproductions", new ArrayList<>(reproductions));
        if (chainWith != null) finding.put("chain_with", new ArrayList<>(chainWith));
        finding.put("timestamp", java.time.Instant.now().toString());
        findings.add(finding);
        while (findings.size() > MAX_FINDINGS) {
            findings.remove(0);
        }
        notifyChange();
        return finding;
    }

    /**
     * Set the lifecycle status of a finding by its in-memory id.
     * Accepts any status string (open / confirmed / reopened / retest /
     * fixed / regressed / false_positive / stale) so it interoperates with
     * the Python .burp-intel status + retest vocabulary. Returns the mutated
     * finding, or null if no finding has that id.
     */
    public synchronized Map<String, Object> setStatus(String id, String status) {
        if (id == null || id.isEmpty() || status == null) return null;
        for (Map<String, Object> f : findings) {
            Object fid = f.get("id");
            if (fid != null && id.equals(String.valueOf(fid))) {
                f.put("status", status);
                notifyChange();
                return f;
            }
        }
        return null;
    }

    /**
     * Replace the in-memory findings with the contents of a JSON array
     * (as produced by exportJson) and advance the id counter past the
     * highest restored id so new findings never collide. Called once at
     * extension load to restore state persisted in the Burp project.
     */
    public synchronized void loadFromJson(String json) {
        if (json == null || json.isBlank()) return;
        List<Object> parsed;
        try {
            parsed = com.praetor.util.JsonUtil.parseArray(json);
        } catch (Exception e) {
            return; // corrupt persisted blob — start empty rather than crash load
        }
        if (parsed == null) return;
        findings.clear();
        int maxId = 0;
        for (Object o : parsed) {
            if (!(o instanceof Map)) continue;
            @SuppressWarnings("unchecked")
            Map<String, Object> f = new LinkedHashMap<>((Map<String, Object>) o);
            f.putIfAbsent("status", "open");
            findings.add(f);
            Object fid = f.get("id");
            if (fid instanceof Number) {
                maxId = Math.max(maxId, ((Number) fid).intValue());
            } else if (fid != null) {
                try { maxId = Math.max(maxId, Integer.parseInt(String.valueOf(fid))); }
                catch (NumberFormatException ignored) {}
            }
        }
        idCounter.set(maxId);
        notifyChange();
    }

    public synchronized List<Map<String, Object>> getAll(String filterEndpoint) {
        if (filterEndpoint == null || filterEndpoint.isEmpty()) {
            return Collections.unmodifiableList(new ArrayList<>(findings));
        }
        return findings.stream()
            .filter(f -> {
                String ep = (String) f.get("endpoint");
                return ep != null && ep.contains(filterEndpoint);
            })
            .toList();
    }

    public synchronized String exportMarkdown() {
        return FindingsMarkdown.export(findings);
    }
    public synchronized String exportJson() {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < findings.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(com.praetor.util.JsonUtil.toJson(findings.get(i)));
        }
        return sb.append("]").toString();
    }

    /**
     * Returns true if (vulnType, title) hits the NEVER SUBMIT blocklist.
     * Title is matched case-insensitively as substring against the phrase list.
     */
    public static boolean isNeverSubmit(String vulnType, String title) {
        if (vulnType != null && NEVER_SUBMIT_TYPES.contains(vulnType.toLowerCase())) {
            return true;
        }
        if (title == null) return false;
        String lower = title.toLowerCase();
        for (String phrase : NEVER_SUBMIT_TITLE_PHRASES) {
            if (lower.contains(phrase)) return true;
        }
        return false;
    }

    /** Returns true if vulnType requires reproductions[] with >= 3 entries (Rule 10a). */
    public static boolean requiresReproductions(String vulnType) {
        return vulnType != null && TIMING_BLIND_TYPES.contains(vulnType.toLowerCase());
    }

    /** Returns true if a finding with the given id exists in the store. */
    public synchronized boolean hasFinding(String id) {
        if (id == null || id.isEmpty()) return false;
        for (Map<String, Object> f : findings) {
            Object fid = f.get("id");
            if (fid != null && id.equals(String.valueOf(fid))) return true;
        }
        return false;
    }

    /**
     * Look up an existing finding by (endpoint, vuln_type, title) — the same
     * key Python uses in _deduplicate_finding minus `parameter` (which the
     * Java FindingsStore doesn't track). Returns null when none match.
     * Used by NotesHandler to surface a 409-style duplicate instead of
     * silently re-appending — saves a few KB of memory + makes the in-memory
     * dashboard match the persistent .burp-intel/ store.
     */
    public synchronized Map<String, Object> findExistingByKey(String endpoint, String vulnType, String title) {
        if (endpoint == null) endpoint = "";
        if (vulnType == null) vulnType = "";
        if (title == null) title = "";
        for (Map<String, Object> f : findings) {
            String ep = String.valueOf(f.getOrDefault("endpoint", ""));
            String vt = String.valueOf(f.getOrDefault("vuln_type", ""));
            String ti = String.valueOf(f.getOrDefault("title", ""));
            if (ep.equals(endpoint) && vt.equals(vulnType) && ti.equals(title)) {
                return f;
            }
        }
        return null;
    }

    /** Hard-delete a finding by its in-memory id. Returns true if removed. */
    public synchronized boolean removeById(String id) {
        if (id == null || id.isEmpty()) return false;
        Map<String, Object> target = null;
        for (Map<String, Object> f : findings) {
            Object fid = f.get("id");
            if (fid != null && id.equals(String.valueOf(fid))) {
                target = f;
                break;
            }
        }
        if (target == null) return false;
        boolean removed = findings.remove(target);
        if (removed) notifyChange();
        return removed;
    }
}
