package org.tsicoop.dpdpcms.service.v1;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.tsicoop.dpdpcms.framework.Action;
import org.tsicoop.dpdpcms.framework.BrandConfig;
import org.tsicoop.dpdpcms.framework.InputProcessor;
import org.tsicoop.dpdpcms.framework.OutputProcessor;
import org.tsicoop.dpdpcms.util.AppActivation;
import org.tsicoop.dpdpcms.util.LegalBasis;
import org.tsicoop.dpdpcms.util.PolicyBlock;
import org.tsicoop.dpdpcms.util.Constants;
import org.tsicoop.dpdpcms.util.WidgetRules;
import org.tsicoop.dpdpcms.util.WidgetStore;

import java.time.Instant;
import java.util.*;

/** The console's side of the hosted widget. The browser's side is WidgetPublic. */
public class Widget implements Action {
    private static final Set<String> SETTINGS = Set.of("branding", "labels", "cleanup", "anonymous_retention_days", "integrations");

    @Override
    public boolean validate(String method, HttpServletRequest req, HttpServletResponse res) {
        if (!"POST".equalsIgnoreCase(method)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_METHOD_NOT_ALLOWED, "Method Not Allowed", "Only POST is supported.", req.getRequestURI());
            return false;
        }
        return InputProcessor.validate(req, res);
    }

    @Override
    @SuppressWarnings("unchecked")
    public void post(HttpServletRequest req, HttpServletResponse res) {
        try {
            JSONObject input = InputProcessor.getInput(req);
            String func = String.valueOf(input.get("_func")).toLowerCase();
            boolean reading = func.equals("get_widget") || func.equals("preview_widget");
            if (!reading && InputProcessor.rejectIfOperator(req, res)) return;
            UUID appId;
            try { appId = UUID.fromString(String.valueOf(input.get("app_id"))); }
            catch (IllegalArgumentException e) { error(req, res, 400, "'app_id' is required."); return; }
            WidgetStore.Widget w = WidgetStore.load(appId);
            if (w == null) { error(req, res, 404, "App not found."); return; }
            if (!InputProcessor.callerOwns(req, w.fiduciaryId)) { error(req, res, 403, "You may only access apps for your own fiduciary."); return; }
            if (!"website".equals(w.appType)) { error(req, res, 400, "Only a website App can have a widget."); return; }
            String actor = InputProcessor.getEmail(req);
            UUID loginUserId = InputProcessor.getAuthenticatedUserId(req);

            switch (func) {
                case "get_widget":
                    OutputProcessor.send(res, 200, describe(w));
                    break;
                case "save_widget": {
                    JSONObject given = given(input);
                    String problem = WidgetRules.settingsProblem(given);
                    if (problem == null) problem = integrationsAgainstNotice(w, given);
                    if (problem != null) { error(req, res, 400, problem); return; }
                    List<String> before = w.active ? WidgetStore.activationProblems(w) : List.of();
                    Integer retention = w.retentionDays;
                    apply(w, given);
                    if (w.active) {
                        List<String> broken = new ArrayList<>(WidgetStore.activationProblems(w));
                        broken.removeAll(before);
                        if (!broken.isEmpty()) { error(req, res, 409, "The widget is active and this change would break it: " + String.join(" ", broken)); return; }
                    }
                    WidgetStore.save(w, actor);
                    audit(w, loginUserId, "WIDGET_SAVED", "settings=" + String.join(",", new TreeSet<String>(given.keySet())));
                    if (!Objects.equals(retention, w.retentionDays)) audit(w, loginUserId, "WIDGET_RETENTION_CHANGED", "from=" + retention + " to=" + w.retentionDays);
                    OutputProcessor.send(res, 200, describe(w));
                    break;
                }
                case "preview_widget": {
                    // What a browser would be given if these settings were saved. Nothing is saved or recorded.
                    JSONObject given = given(input);
                    String problem = WidgetRules.settingsProblem(given);
                    if (problem == null) problem = integrationsAgainstNotice(w, given);
                    if (problem != null) { error(req, res, 400, problem); return; }
                    apply(w, given);
                    WidgetStore.Notice notice = WidgetStore.visitorNotice(w.fiduciaryId);
                    if (notice == null) { error(req, res, 409, "There is no active policy for the persona 'online_visitor'."); return; }
                    OutputProcessor.send(res, 200, preview(w, notice));
                    break;
                }
                case "activate_widget": {
                    if (!Boolean.TRUE.equals(input.get("not_directed_at_children"))) { error(req, res, 400, "Activation needs your declaration that the website is not directed at children ('not_directed_at_children': true)."); return; }
                    List<String> problems = WidgetStore.activationProblems(w);
                    if (!problems.isEmpty()) { error(req, res, 409, "The widget cannot be activated: " + String.join(" ", problems)); return; }
                    w.active = true;
                    w.declaredBy = actor;
                    w.declaredAt = Instant.now().toString();
                    WidgetStore.save(w, actor);
                    // The widget and the App's API key (a website's own banner and backend) are switched on and off separately.
                    audit(w, loginUserId, "WIDGET_ACTIVATED", "declared_not_directed_at_children=true");
                    OutputProcessor.send(res, 200, describe(w));
                    break;
                }
                case "deactivate_widget":
                    if (w.active) {
                        w.active = false;
                        WidgetStore.save(w, actor);
                        audit(w, loginUserId, "WIDGET_DEACTIVATED", "");
                    }
                    OutputProcessor.send(res, 200, describe(w));
                    break;
                case "get_snippet": {
                    // The console is served by the CMS, so the browser's own origin is the CMS's public address.
                    String base = req.getHeader("Origin") != null ? req.getHeader("Origin") : req.getScheme() + "://" + req.getServerName();
                    JSONObject out = new JSONObject();
                    out.put("script", "<script src=\"" + base.replaceAll("[\"<>\\s]", "") + "/widget/v1/consent.js\" data-app-id=\"" + appId + "\" defer></script>");
                    String clean = base.replaceAll("[\"<>\\s]", "");
                    // For a site that uses Google tags: the adapter goes first, so Consent Mode is denied before any tag runs.
                    out.put("google_script", "<script src=\"" + clean + "/widget/v1/adapters/google.js\"></script>\n" + out.get("script"));
                    out.put("google_template_url", clean + "/widget/v1/gtm/dpdp-consent-template.tpl");
                    out.put("widget_url", clean + "/widget/v1/consent.js?app_id=" + appId);
                    out.put("adapter_url", clean + "/widget/v1/adapters/google.js?defaults=off");
                    out.put("content_security_policy", "Allow " + base + " in script-src and connect-src.");
                    JSONArray addresses = new JSONArray();
                    addresses.addAll(w.origins);
                    out.put("web_addresses", addresses);
                    out.put("active", w.active);
                    OutputProcessor.send(res, 200, out);
                    break;
                }
                default:
                    error(req, res, 400, "Unknown or unsupported '_func' value: " + func);
            }
        } catch (Exception e) {
            e.printStackTrace();
            error(req, res, 500, "The request could not be processed.");
        }
    }

    @SuppressWarnings("unchecked")
    private static JSONObject given(JSONObject input) {
        JSONObject given = new JSONObject();
        for (String key : SETTINGS) if (input.containsKey(key)) given.put(key, input.get(key));
        return given;
    }

    /** A mapping may name only purposes of the live online_visitor notice. */
    private static String integrationsAgainstNotice(WidgetStore.Widget w, JSONObject given) throws Exception {
        if (!given.containsKey("integrations")) return null;
        WidgetStore.Notice notice = WidgetStore.visitorNotice(w.fiduciaryId);
        Set<String> purposes = notice == null ? Set.of() : notice.purposes();
        List<String> unknown = WidgetRules.unknownPurposes(given.get("integrations"), purposes);
        return unknown.isEmpty() ? null : "These purposes are not in the live online_visitor policy: " + String.join(", ", unknown) + ".";
    }

    /** Puts settings that have passed WidgetRules.settingsProblem onto the widget. */
    private static void apply(WidgetStore.Widget w, JSONObject given) {
        if (given.containsKey("branding")) w.branding = (JSONObject) given.get("branding");
        if (given.containsKey("labels")) w.labels = (JSONObject) given.get("labels");
        if (given.containsKey("cleanup")) w.cleanup = (JSONObject) given.get("cleanup");
        if (given.containsKey("integrations")) w.integrations = (JSONObject) given.get("integrations");
        if (given.containsKey("anonymous_retention_days")) {
            Object days = given.get("anonymous_retention_days");
            w.retentionDays = days == null ? null : ((Number) days).intValue();
        }
    }

    @SuppressWarnings("unchecked")
    private static JSONObject preview(WidgetStore.Widget w, WidgetStore.Notice notice) throws Exception {
        JSONObject policy = new JSONObject();
        policy.put("policy_id", notice.policyId);
        policy.put("version", notice.version);
        policy.put("content", WidgetRules.withLabels(notice.content, w.labels, true));
        Set<String> closedNow = new Consent().getClosedPurposes(w.fiduciaryId);
        JSONArray closed = new JSONArray();
        for (String id : notice.purposes()) if (closedNow.contains(id)) closed.add(id);
        policy.put("closed_purposes", closed);
        JSONObject out = new JSONObject();
        out.put("branding", w.branding);
        out.put("powered_by", BrandConfig.name());
        out.put("cleanup", new JSONObject()); // a preview has nothing to clear
        out.put("integrations", w.integrations);
        out.put("policy", policy);
        return out;
    }

    private static void error(HttpServletRequest req, HttpServletResponse res, int status, String message) {
        String title = status == 400 ? "Bad Request" : status == 403 ? "Forbidden" : status == 404 ? "Not Found" : status == 409 ? "Conflict" : "Internal Server Error";
        OutputProcessor.errorResponse(res, status, title, message, req.getRequestURI());
    }

    private static void audit(WidgetStore.Widget w, UUID loginUserId, String action, String detail) {
        new Audit().logEventAsync("APP", w.fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, loginUserId, action, ("app=" + w.appId + " " + detail).trim());
    }

    @SuppressWarnings("unchecked")
    private static JSONObject describe(WidgetStore.Widget w) throws Exception {
        JSONObject out = new JSONObject();
        out.put("app_id", w.appId.toString());
        out.put("name", w.appName);
        out.put("status", w.active ? "ACTIVE" : "INACTIVE");
        out.put("saved", w.saved);
        out.put("branding", w.branding);
        out.put("labels", w.labels);
        out.put("cleanup", w.cleanup);
        out.put("integrations", w.integrations);
        out.put("anonymous_retention_days", w.retentionDays);
        out.put("declared_not_for_children_by", w.declaredBy);
        out.put("declared_not_for_children_at", w.declaredAt);
        JSONArray origins = new JSONArray();
        origins.addAll(w.origins);
        out.put("web_addresses", origins);
        JSONObject missing = new JSONObject();
        WidgetStore.missingLabels(w).forEach((language, labels) -> {
            JSONArray a = new JSONArray();
            a.addAll(labels);
            missing.put(language, a);
        });
        out.put("missing_labels", missing);
        WidgetStore.Notice notice = WidgetStore.visitorNotice(w.fiduciaryId);
        out.put("languages", languages(notice));
        out.put("notice", noticeSummary(notice));
        JSONArray problems = new JSONArray();
        problems.addAll(WidgetStore.activationProblems(w));
        // While active, these are warnings: a later policy version may have added a language, which shows English labels.
        out.put("problems", problems);
        return out;
    }

    @SuppressWarnings("unchecked")
    private static JSONArray languages(WidgetStore.Notice n) {
        Set<String> found = new TreeSet<>();
        if (n != null) for (Object o : n.content.entrySet()) {
            Map.Entry<?, ?> e = (Map.Entry<?, ?>) o;
            if (e.getValue() instanceof JSONObject) found.add(String.valueOf(e.getKey()));
        }
        JSONArray out = new JSONArray();
        out.addAll(found);
        return out;
    }

    /** What the setup page shows of the notice: which policy it is and its purposes. Null if there is none. */
    @SuppressWarnings("unchecked")
    private static JSONObject noticeSummary(WidgetStore.Notice n) {
        if (n == null) return null;
        JSONObject block = PolicyBlock.of(n.content, null), out = new JSONObject();
        out.put("policy_id", n.policyId);
        out.put("version", n.version);
        out.put("title", block.get("title"));
        JSONArray purposes = new JSONArray();
        for (String id : n.purposes()) {
            JSONObject source = PolicyBlock.purpose(block, id), one = new JSONObject();
            one.put("id", id);
            one.put("name", source.get("name"));
            one.put("description", source.get("description"));
            one.put("consent_based", LegalBasis.isConsent(source));
            purposes.add(one);
        }
        out.put("purposes", purposes);
        return out;
    }
}
