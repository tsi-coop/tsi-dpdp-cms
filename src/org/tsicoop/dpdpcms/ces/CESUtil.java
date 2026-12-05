package org.tsicoop.dpdpcms.ces;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;

import java.io.*;

public class CESUtil {

    public static JSONObject readJSON(String filePath) {
        JSONParser parser = new JSONParser();
        JSONObject jsonObject = new JSONObject();
        StringBuffer buff = new StringBuffer();
        try {
            InputStream inputStream = new FileInputStream(filePath);
            if (inputStream != null) {
                try (InputStreamReader isReader = new InputStreamReader(inputStream);
                     BufferedReader reader = new BufferedReader(isReader)) { // BufferedReader for efficient line reading
                    String line;
                    while ((line = reader.readLine()) != null) {
                        buff.append(line);
                    }
                } catch (Exception e) {
                    System.err.println("Error reading stream: " + e.getMessage());
                }
            }
            jsonObject = (JSONObject) parser.parse(buff.toString());
        } catch (Exception e) {
            System.err.println("Error reading JSON file from path " + filePath + ": " + e.getMessage());
        }
        return jsonObject;
    }

    public static JSONArray readJSONArray(String filePath) {
        JSONParser parser = new JSONParser();
        JSONArray jsonArr = new JSONArray();
        StringBuffer buff = new StringBuffer();
        try {
            InputStream inputStream = new FileInputStream(filePath);
            if (inputStream != null) {
                try (InputStreamReader isReader = new InputStreamReader(inputStream);
                     BufferedReader reader = new BufferedReader(isReader)) { // BufferedReader for efficient line reading
                    String line;
                    while ((line = reader.readLine()) != null) {
                        buff.append(line);
                    }
                } catch (Exception e) {
                    System.err.println("Error reading stream: " + e.getMessage());
                }
            }
            jsonArr = (JSONArray) parser.parse(buff.toString());
        } catch (Exception e) {
            System.err.println("Error reading JSON file from path " + filePath + ": " + e.getMessage());
        }
        return jsonArr;
    }
}
