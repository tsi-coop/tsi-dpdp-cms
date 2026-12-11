package org.tsicoop.dpdpcms.util;

/**
 * Stops a spreadsheet from running a CSV value as a formula. A value whose first non-space character is = + - @, or
 * that starts with a tab or carriage return, gets a leading apostrophe, so Excel, LibreOffice and Google Sheets show
 * it as text. Plain numbers such as -5 or -2.5 are left alone.
 */
public final class CsvSafe {
    private CsvSafe() {}

    public static String cell(String v) {
        if (v == null || v.isEmpty()) return v;
        char first = v.charAt(0);
        if (first == '\t' || first == '\r') return "'" + v;
        String t = v.stripLeading();
        if (t.isEmpty()) return v;
        char c = t.charAt(0);
        if (c != '=' && c != '+' && c != '-' && c != '@') return v;
        if (t.matches("[-+]?\\d+(\\.\\d+)?")) return v;
        return "'" + v;
    }
}
