package org.tsicoop.dpdpcms.util;

import org.junit.jupiter.api.Test;
import org.tsicoop.dpdpcms.framework.CsvWriter;

import java.io.StringWriter;

import static org.junit.jupiter.api.Assertions.*;

/** Exported CSV values never start a spreadsheet formula. */
class CsvSafeTest {

    @Test
    void formulaStartsGetAnApostrophe() {
        assertEquals("'=HYPERLINK(\"http://x\",\"y\")", CsvSafe.cell("=HYPERLINK(\"http://x\",\"y\")"));
        assertEquals("'+cmd", CsvSafe.cell("+cmd"));
        assertEquals("'-2+3", CsvSafe.cell("-2+3"));
        assertEquals("'@SUM(A1)", CsvSafe.cell("@SUM(A1)"));
        assertEquals("'\t=1", CsvSafe.cell("\t=1"));
        assertEquals("'\r=1", CsvSafe.cell("\r=1"));
        assertEquals("'  =1", CsvSafe.cell("  =1"), "leading spaces do not hide a formula");
    }

    @Test
    void ordinaryValuesAndNumbersAreLeftAlone() {
        assertNull(CsvSafe.cell(null));
        assertEquals("", CsvSafe.cell(""));
        assertEquals("Order fulfilment", CsvSafe.cell("Order fulfilment"));
        assertEquals("a=b", CsvSafe.cell("a=b"));
        assertEquals("-5", CsvSafe.cell("-5"));
        assertEquals("-2.5", CsvSafe.cell("-2.5"));
        assertEquals("+91", CsvSafe.cell("+91"));
    }

    @Test
    void theRopaWriterAppliesIt() throws Exception {
        StringWriter sw = new StringWriter();
        CsvWriter w = new CsvWriter(sw, ',');
        w.writeRecord(new String[]{"=1+1", "plain", " @x"});
        w.flush(); w.close();
        String out = sw.toString();
        assertTrue(out.startsWith("'=1+1,plain,"), out);
        assertTrue(out.contains("' @x") || out.contains("'@x") , out);
        assertFalse(out.matches("(?s).*(^|,)\\s*[=@].*"), out);
    }
}
