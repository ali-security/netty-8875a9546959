/*
 * Copyright 2022 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.handler.ssl;

import io.netty.buffer.ByteBuf;
import io.netty.util.CharsetUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.io.ByteArrayInputStream;
import java.security.KeyException;
import java.security.cert.CertificateException;
import java.time.Duration;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class PemReaderTest {

    // The inputs used by the ReDoS tests below would take minutes or longer with the previous quadratic patterns,
    // while parsing them now takes a few milliseconds. The timeout is only there so a regression fails the test
    // instead of hanging the build, so it is deliberately very generous.
    private static final Duration REDOS_TIMEOUT = Duration.ofSeconds(30);
    private static final int REDOS_SIZE = 256 * 1024;

    private static String repeat(String s, int times) {
        StringBuilder sb = new StringBuilder(s.length() * times);
        for (int i = 0; i < times; i++) {
            sb.append(s);
        }
        return sb.toString();
    }

    private static void assertCertificatesRejectedQuickly(final String pem) {
        assertTimeoutPreemptively(REDOS_TIMEOUT, new Executable() {
            @Override
            public void execute() {
                assertThrows(CertificateException.class, new Executable() {
                    @Override
                    public void execute() throws Throwable {
                        PemReader.readCertificates(new ByteArrayInputStream(pem.getBytes(CharsetUtil.US_ASCII)));
                    }
                });
            }
        });
    }

    private static void assertKeyRejectedQuickly(final String pem) {
        assertTimeoutPreemptively(REDOS_TIMEOUT, new Executable() {
            @Override
            public void execute() {
                assertThrows(KeyException.class, new Executable() {
                    @Override
                    public void execute() throws Throwable {
                        PemReader.readPrivateKey(new ByteArrayInputStream(pem.getBytes(CharsetUtil.US_ASCII)));
                    }
                });
            }
        });
    }

    private static void assertSingleCertificate(String pem) throws Exception {
        ByteBuf[] certs = PemReader.readCertificates(new ByteArrayInputStream(pem.getBytes(CharsetUtil.US_ASCII)));
        try {
            assertThat(certs).hasSize(1);
        } finally {
            for (ByteBuf cert : certs) {
                cert.release();
            }
        }
    }

    @Test
    public void longRunOfDashesMustNotBeQuadratic() {
        String pem = repeat("-", REDOS_SIZE);
        assertCertificatesRejectedQuickly(pem);
        assertKeyRejectedQuickly(pem);
    }

    @Test
    public void longRunOfDashesAfterBodyMustNotBeQuadratic() {
        // Valid header and body, but the footer is replaced by a long run of dashes.
        assertCertificatesRejectedQuickly(
                "-----BEGIN CERTIFICATE-----\nMIIB\n" + repeat("-", REDOS_SIZE));
        assertKeyRejectedQuickly(
                "-----BEGIN PRIVATE KEY-----\nMIIB\n" + repeat("-", REDOS_SIZE));
    }

    @Test
    public void longRunOfDashesAfterHeaderLabelMustNotBeQuadratic() {
        assertCertificatesRejectedQuickly("-----BEGIN CERTIFICATE" + repeat("-", REDOS_SIZE));
        assertKeyRejectedQuickly("-----BEGIN PRIVATE KEY" + repeat("-", REDOS_SIZE));
    }

    @Test
    public void repeatedLabelTextMustNotBeQuadratic() {
        assertCertificatesRejectedQuickly("-----BEGIN " + repeat("CERTIFICATE", REDOS_SIZE / 11));
        assertKeyRejectedQuickly("-----BEGIN " + repeat("PRIVATE KEY", REDOS_SIZE / 11));
        assertCertificatesRejectedQuickly("-----BEGIN CERTIFICATE-----\nMIIB\n-----END " +
                repeat("CERTIFICATE", REDOS_SIZE / 11));
    }

    @Test
    public void repeatedBeginMustNotBeQuadratic() {
        assertCertificatesRejectedQuickly(repeat("-----BEGIN ", REDOS_SIZE / 11));
        assertKeyRejectedQuickly(repeat("-----BEGIN ", REDOS_SIZE / 11));
        assertCertificatesRejectedQuickly(repeat("BEGIN ", REDOS_SIZE / 6));
    }

    @Test
    public void headerWithManyDashesMustStillBeAccepted() throws Exception {
        // Dashes are not limited to the usual five, make sure we still accept arbitrary many of them.
        String dashes = repeat("-", 1000);
        assertSingleCertificate(dashes + "BEGIN CERTIFICATE" +
                dashes + "\nMIIB\n" + dashes + "END CERTIFICATE" + dashes + "\n");
        ByteBuf key = PemReader.readPrivateKey(new ByteArrayInputStream((dashes + "BEGIN PRIVATE KEY" +
                dashes + "\nMIIB\n" + dashes + "END PRIVATE KEY" + dashes + "\n").getBytes(CharsetUtil.US_ASCII)));
        key.release();
    }

    @Test
    public void headerMustStartWithDash() {
        assertCertificatesRejectedQuickly("BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
        assertKeyRejectedQuickly("BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n");
    }

    @Test
    public void labelsMustBeStillRecognized() throws Exception {
        // Other labels that contain CERTIFICATE must still be recognized as certificate blocks by the patterns.
        for (String label : Arrays.asList("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE")) {
            assertSingleCertificate("-----BEGIN " + label + "-----\r\nMIIB\r\n-----END " + label + "-----");
        }
        for (String label : Arrays.asList("PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY")) {
            PemReader.readPrivateKey(new ByteArrayInputStream(("-----BEGIN " + label +
                    "-----\r\nMIIB\r\n-----END " + label + "-----").getBytes(CharsetUtil.US_ASCII))).release();
        }
        assertCertificatesRejectedQuickly("-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n");
    }
}
