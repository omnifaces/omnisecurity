/*
 * Copyright OmniFaces
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */
package org.omnifaces.security.internal;

import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;

/**
 * Reads the JSON of a provider.
 */
final class ProviderJson {

    private static final String INVALID = "its answer is no valid JSON";

    private ProviderJson() {
        throw new AssertionError();
    }

    /**
     * Returns the strings, numbers and booleans of the given JSON object, by name, as text.
     */
    static Map<String, String> readObject(byte[] json) throws ProviderException {
        return toMap(read(json));
    }

    /**
     * Returns the objects of the given JSON array, each as {@link #readObject(byte[])} returns one.
     */
    static List<Map<String, String>> readArray(byte[] json) throws ProviderException {
        if (!(read(json) instanceof JsonArray array)) {
            throw new ProviderException(INVALID);
        }

        var objects = new ArrayList<Map<String, String>>();

        for (var value : array) {
            objects.add(toMap(value));
        }

        return objects;
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns the given JSON. Johnzon throws {@link StackOverflowError} on JSON which is nested too deeply, and Parsson a {@link RuntimeException}.
     */
    private static JsonValue read(byte[] json) throws ProviderException {
        try (var reader = Json.createReader(new ByteArrayInputStream(json))) {
            return reader.readValue();
        }
        catch (RuntimeException | StackOverflowError e) {
            throw new ProviderException(INVALID, e);
        }
    }

    private static Map<String, String> toMap(JsonValue value) throws ProviderException {
        if (!(value instanceof JsonObject object)) {
            throw new ProviderException(INVALID);
        }

        var claims = new HashMap<String, String>();
        object.forEach((name, claim) -> {
            switch (claim.getValueType()) {
                case STRING -> claims.put(name, ((JsonString) claim).getString());
                case NUMBER, TRUE, FALSE -> claims.put(name, claim.toString());
                default -> { // An object, an array or null is no claim which is read here.
                }
            }
        });
        return claims;
    }

}
