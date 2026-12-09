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
import io.netty.util.internal.PlatformDependent;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.security.KeyException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class PemReaderTest {
    private static final String CA_BODY =
            "MIIBhTCCASugAwIBAgIUNaUTTs2faenxSK/7nGAbTHrZnUYwCgYIKoZIzj0EAwIw\n" +
            "GDEWMBQGA1UEAwwNTmV0dHkgVGVzdCBDQTAeFw0yNjExMjYwODQwNTNaFw0zNjEx\n" +
            "MjMwODQwNTNaMBgxFjAUBgNVBAMMDU5ldHR5IFRlc3QgQ0EwWTATBgcqhkjOPQIB\n" +
            "BggqhkjOPQMBBwNCAAS0q16jzOr+wS2iRS1QAbzlsEmpszFsdXK5mjKCwmo6Nk1J\n" +
            "DJCI0S2EJbnshX2u+X6wbqXcHLK7RlcBXufNzFpKo1MwUTAdBgNVHQ4EFgQUfdSz\n" +
            "NHQD4xOt1vHbpiRDaLnMKcowHwYDVR0jBBgwFoAUfdSzNHQD4xOt1vHbpiRDaLnM\n" +
            "KcowDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiBKRhCMlA9XeyO5\n" +
            "IMQv7ORllIxnIRjyBWI45Zn1tlC9vQIhANcMTCEx4DB07nIBHpTLLmonEG/ZFj9F\n";

    private static final String CA =
            "-----BEGIN CERTIFICATE-----\n" +
            CA_BODY +
            "vYlnvQ4fLsoV\n" +
            "-----END CERTIFICATE-----\n";

    // Generated with: openssl x509 -in ca.pem -trustout -addreject serverAuth
    // The DER encoded certificate is followed by an X509_CERT_AUX structure that rejects serverAuth.
    private static final String TRUSTED_CA_REJECT_SERVER_AUTH =
            "-----BEGIN TRUSTED CERTIFICATE-----\n" +
            CA_BODY +
            "vYlnvQ4fLsoVMAygCgYIKwYBBQUHAwE=\n" +
            "-----END TRUSTED CERTIFICATE-----\n";

    // Same content as above but with a "CERTIFICATE" label, so the trust settings show up as trailing data.
    private static final String CA_WITH_TRAILING_DATA =
            "-----BEGIN CERTIFICATE-----\n" +
            CA_BODY +
            "vYlnvQ4fLsoVMAygCgYIKwYBBQUHAwE=\n" +
            "-----END CERTIFICATE-----\n";

    // The inputs used by the ReDoS tests below would take minutes or longer with the previous quadratic patterns,
    // while parsing them now takes a few milliseconds. The timeout is only there so a regression fails the test
    // instead of hanging the build, so it is deliberately very generous.
    private static final Duration REDOS_TIMEOUT = Duration.ofSeconds(30);
    private static final int REDOS_SIZE = 256 * 1024;

    private static ByteArrayInputStream in(String pem) {
        return new ByteArrayInputStream(pem.getBytes(CharsetUtil.US_ASCII));
    }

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
        assertSingleCertificate("-----BEGIN CERTIFICATE-----\r\nMIIB\r\n-----END CERTIFICATE-----");
        // Other labels that contain CERTIFICATE must still be recognized as certificate blocks by the patterns, but
        // they are skipped as only plain CERTIFICATE blocks are supported.
        for (String label : Arrays.asList("TRUSTED CERTIFICATE", "X509 CERTIFICATE")) {
            String block = "-----BEGIN " + label + "-----\r\nMIIB\r\n-----END " + label + "-----";
            assertCertificatesRejectedQuickly(block);
            // A skipped block must not hide a following plain CERTIFICATE block.
            assertSingleCertificate(block + "\r\n-----BEGIN CERTIFICATE-----\r\nMIIB\r\n-----END CERTIFICATE-----");
        }
        for (String label : Arrays.asList("PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY")) {
            PemReader.readPrivateKey(new ByteArrayInputStream(("-----BEGIN " + label +
                    "-----\r\nMIIB\r\n-----END " + label + "-----").getBytes(CharsetUtil.US_ASCII))).release();
        }
        assertCertificatesRejectedQuickly("-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n");
    }

    @Test
    public void certificateLabelIsMatchedCaseInsensitive() throws Exception {
        // The patterns are case-insensitive, so a plain certificate label in lower case is still accepted while
        // other labels are skipped regardless of their case.
        assertSingleCertificate("-----BEGIN certificate-----\nMIIB\n-----END certificate-----\n");
        assertCertificatesRejectedQuickly(
                "-----BEGIN trusted certificate-----\nMIIB\n-----END trusted certificate-----\n");
        // Header and footer labels must both be plain CERTIFICATE labels.
        assertCertificatesRejectedQuickly("-----BEGIN CERTIFICATE-----\nMIIB\n-----END TRUSTED CERTIFICATE-----\n");
        assertCertificatesRejectedQuickly("-----BEGIN TRUSTED CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
    }

    @Test
    public void trustedCertificateBlocksAreSkipped() throws Exception {
        ByteBuf[] bufs = PemReader.readCertificates(in(TRUSTED_CA_REJECT_SERVER_AUTH + CA));
        try {
            assertThat(bufs.length).isEqualTo(1);
        } finally {
            for (ByteBuf buf : bufs) {
                buf.release();
            }
        }

        X509Certificate[] certs = SslContext.toX509Certificates(in(CA + TRUSTED_CA_REJECT_SERVER_AUTH));
        assertThat(certs).hasSize(1);
        assertThat(certs[0].getSubjectX500Principal().getName()).isEqualTo("CN=Netty Test CA");
    }

    @Test
    public void onlyTrustedCertificateBlocksMustFail() {
        assertThatThrownBy(new ThrowingCallable() {
            @Override
            public void call() throws Throwable {
                PemReader.readCertificates(in(TRUSTED_CA_REJECT_SERVER_AUTH));
            }
        })
                .isInstanceOf(CertificateException.class)
                .hasMessageContaining("found no certificates")
                .hasMessageContaining("TRUSTED CERTIFICATE");
        assertThatThrownBy(new ThrowingCallable() {
            @Override
            public void call() throws Throwable {
                SslContextBuilder.forClient().trustManager(in(TRUSTED_CA_REJECT_SERVER_AUTH));
            }
        })
                .isInstanceOf(IllegalArgumentException.class)
                .hasCauseInstanceOf(CertificateException.class);
    }

    @Test
    public void onlyTrustedCertificateBlocksInFileMustFail() throws Exception {
        final File file = PlatformDependent.createTempFile("netty-trusted-ca", ".pem", null);
        try {
            OutputStream out = new FileOutputStream(file);
            try {
                out.write(TRUSTED_CA_REJECT_SERVER_AUTH.getBytes(CharsetUtil.US_ASCII));
            } finally {
                out.close();
            }
            assertThatThrownBy(new ThrowingCallable() {
                @Override
                public void call() throws Throwable {
                    SslContextBuilder.forClient().trustManager(file);
                }
            })
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasCauseInstanceOf(CertificateException.class);
        } finally {
            file.delete();
        }
    }

    @Test
    public void trailingDataAfterCertificateMustFail() {
        assertThatThrownBy(new ThrowingCallable() {
            @Override
            public void call() throws Throwable {
                SslContext.toX509Certificates(in(CA_WITH_TRAILING_DATA));
            }
        })
                .isInstanceOf(CertificateException.class)
                .hasMessageContaining("Unexpected data");
        assertThatThrownBy(new ThrowingCallable() {
            @Override
            public void call() throws Throwable {
                SslContext.toX509Certificates(in(CA + CA_WITH_TRAILING_DATA));
            }
        })
                .isInstanceOf(CertificateException.class)
                .hasMessageContaining("Unexpected data");
    }
}
