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

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Random;
import java.util.zip.DataFormatException;
import java.util.zip.Deflater;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class CompressionUtilsTest {

    @Test
    public void testRoundTrip() throws Exception {
        byte[] original = "<samlp:Response>test</samlp:Response>".getBytes(StandardCharsets.UTF_8);
        byte[] inflated = readAll(CompressionUtils.inflate(deflate(original)));
        Assertions.assertArrayEquals(original, inflated);
    }

    @Test
    public void testRoundTripSpanningMultipleBuffers() throws Exception {
        // Highly compressible but non-trivial content, much larger than twice the deflated size
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 20000; i++) {
            sb.append("<saml:Attribute Name=\"attr").append(i % 97).append("\"/>");
        }
        byte[] original = sb.toString().getBytes(StandardCharsets.UTF_8);
        byte[] inflated = readAll(CompressionUtils.inflate(deflate(original)));
        Assertions.assertArrayEquals(original, inflated);
    }

    @Test
    public void testDecompressionBombRejected() throws Exception {
        byte[] bomb = new byte[CompressionUtils.DEFAULT_MAX_INFLATED_SIZE + 1];
        Arrays.fill(bomb, (byte) 'A');
        byte[] deflated = deflate(bomb);
        Assertions.assertTrue(deflated.length < 10 * 1024);
        Assertions.assertThrows(DataFormatException.class, () -> CompressionUtils.inflate(deflated));
    }

    @Test
    public void testExactlyMaxSizeAccepted() throws Exception {
        byte[] original = new byte[1000];
        Arrays.fill(original, (byte) 'A');
        byte[] inflated = readAll(CompressionUtils.inflate(deflate(original), true, 1000));
        Assertions.assertArrayEquals(original, inflated);
        Assertions.assertThrows(DataFormatException.class,
            () -> CompressionUtils.inflate(deflate(original), true, 999));
    }

    @Test
    public void testTruncatedInputRejected() throws Exception {
        byte[] deflated = deflate("<samlp:Response>test</samlp:Response>".getBytes(StandardCharsets.UTF_8));
        byte[] truncated = Arrays.copyOf(deflated, deflated.length / 2);
        Assertions.assertThrows(DataFormatException.class, () -> CompressionUtils.inflate(truncated));
    }

    @Test
    public void testDeflateRoundTripTinyInputs() throws Exception {
        for (boolean nowrap : new boolean[] {true, false}) {
            for (int size = 0; size <= 16; size++) {
                byte[] original = new byte[size];
                for (int i = 0; i < size; i++) {
                    original[i] = (byte) ('a' + i);
                }
                byte[] deflated = CompressionUtils.deflate(original, nowrap);
                byte[] inflated = readAll(CompressionUtils.inflate(deflated, nowrap));
                Assertions.assertArrayEquals(original, inflated, "size=" + size + ", nowrap=" + nowrap);
            }
        }
    }

    @Test
    public void testDeflateRoundTripLargeInput() throws Exception {
        byte[] original = new byte[100000];
        new Random(42).nextBytes(original);
        byte[] inflated = readAll(CompressionUtils.inflate(CompressionUtils.deflate(original)));
        Assertions.assertArrayEquals(original, inflated);
    }

    private static byte[] deflate(byte[] data) {
        Deflater deflater = new Deflater(Deflater.DEFLATED, true);
        deflater.setInput(data);
        deflater.finish();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        while (!deflater.finished()) {
            int len = deflater.deflate(buffer);
            out.write(buffer, 0, len);
        }
        deflater.end();
        return out.toByteArray();
    }

    private static byte[] readAll(InputStream is) throws Exception {
        try (InputStream in = is) {
            return in.readAllBytes();
        }
    }
}
