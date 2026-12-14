/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements. See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership. The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.cxf.fediz.core.samlsso;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.zip.DataFormatException;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

public final class CompressionUtils {

    /**
     * The default maximum size in bytes of an inflated token (1 MB).
     */
    public static final int DEFAULT_MAX_INFLATED_SIZE = 1024 * 1024;

    private CompressionUtils() {

    }

    public static InputStream inflate(byte[] deflatedToken)
        throws DataFormatException {
        return inflate(deflatedToken, true);
    }

    public static InputStream inflate(byte[] deflatedToken, boolean nowrap)
        throws DataFormatException {
        return inflate(deflatedToken, nowrap, DEFAULT_MAX_INFLATED_SIZE);
    }

    /**
     * Inflate the given token, failing with a DataFormatException if the inflated
     * size would exceed maxInflatedSize bytes.
     */
    public static InputStream inflate(byte[] deflatedToken, boolean nowrap, int maxInflatedSize)
        throws DataFormatException {
        Inflater inflater = new Inflater(nowrap);
        try {
            inflater.setInput(deflatedToken);

            ByteArrayOutputStream inflated = new ByteArrayOutputStream(
                Math.min(Math.max(deflatedToken.length * 2, 64), maxInflatedSize));
            byte[] buffer = new byte[4096];
            while (!inflater.finished()) {
                int len = inflater.inflate(buffer);
                if (len == 0) {
                    if (inflater.finished()) {
                        break;
                    }
                    // Truncated input, or a preset dictionary is required
                    throw new DataFormatException("Inflater can not inflate all the token bytes");
                }
                if (inflated.size() + len > maxInflatedSize) {
                    throw new DataFormatException("Inflated token exceeds the maximum allowed size of "
                                                  + maxInflatedSize + " bytes");
                }
                inflated.write(buffer, 0, len);
            }
            return new ByteArrayInputStream(inflated.toByteArray());
        } finally {
            inflater.end();
        }
    }

    public static byte[] deflate(byte[] tokenBytes) {
        return deflate(tokenBytes, true);
    }

    public static byte[] deflate(byte[] tokenBytes, boolean nowrap) {
        Deflater compresser = new Deflater(Deflater.DEFLATED, nowrap);
        try {
            compresser.setInput(tokenBytes);
            compresser.finish();

            ByteArrayOutputStream deflated = new ByteArrayOutputStream(Math.max(tokenBytes.length, 64));
            byte[] buffer = new byte[4096];
            while (!compresser.finished()) {
                int len = compresser.deflate(buffer);
                deflated.write(buffer, 0, len);
            }
            return deflated.toByteArray();
        } finally {
            compresser.end();
        }
    }
}
