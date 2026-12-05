package org.tsicoop.dpdpcms.framework;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;

/**
 * Headers for the hosted widget's script, which other websites load. The browser may keep it for an hour, and may go on
 * using that copy for a further day while it fetches a new one: if the CMS is briefly unreachable the widget still
 * starts, and applies its 24-hour rule instead of not running at all.
 */
public class WidgetAssetFilter implements Filter {
    public static final String CACHE = "public, max-age=3600, stale-while-revalidate=86400";

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
        HttpServletResponse res = (HttpServletResponse) response;
        res.setHeader("Cache-Control", CACHE);
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
        chain.doFilter(request, response);
    }
}
