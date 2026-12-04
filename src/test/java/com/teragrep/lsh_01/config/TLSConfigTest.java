/*
  logstash-http-input to syslog bridge
  Copyright 2024 Suomen Kanuuna Oy

  Derivative Work of Elasticsearch
  Copyright 2012-2015 Elasticsearch

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
*/
package com.teragrep.lsh_01.config;

import io.netty.handler.ssl.SslContext;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

class TLSConfigTest {

    /**
     * Should create proper object from file with valid values
     */
    @Test
    void testValidPropertyFile() {
        System.setProperty("properties.file", "src/test/resources/properties/TLSTest.properties");
        final boolean expectedEnabled = true;
        final int expectedSslHandshakeTimeout = 5000;
        final String expectedTrustStorePath = "src/test/resources/tls/truststore.jks";
        final String expectedKeyStorePath = "src/test/resources/tls/keystore-server.jks";
        final String expectedTrustStorePassword = "changeit";
        final String expectedKeyStorePassword = "changeit";
        final String expectedProtocol = "TLSv1.3";

        final boolean expectedRelpEnabled = true;
        final String expectedRelpTrustStorePath = "src/test/resources/tls/truststore.jks";
        final String expectedRelpKeyStorePath = "src/test/resources/tls/keystore-client.jks";
        final String expectedRelpTrustStorePassword = "changeit";
        final String expectedRelpKeyStorePassword = "changeit";
        final String expectedRelpProtocol = "TLSv1.3";

        final TLSConfig config = Assertions.assertDoesNotThrow(TLSConfig::new);
        Assertions.assertEquals(expectedEnabled, config.enabled);
        Assertions.assertEquals(expectedSslHandshakeTimeout, config.sslHandshakeTimeout);
        Assertions.assertEquals(expectedTrustStorePath, config.truststorePath);
        Assertions.assertEquals(expectedTrustStorePassword, config.truststorePassword);
        Assertions.assertEquals(expectedKeyStorePath, config.keystorePath);
        Assertions.assertEquals(expectedKeyStorePassword, config.keystorePassword);
        Assertions.assertEquals(expectedProtocol, config.protocol);

        Assertions.assertEquals(expectedRelpEnabled, config.relpEnabled);
        Assertions.assertEquals(expectedRelpTrustStorePath, config.relpTruststorePath);
        Assertions.assertEquals(expectedRelpTrustStorePassword, config.relpTruststorePassword);
        Assertions.assertEquals(expectedRelpKeyStorePath, config.relpKeystorePath);
        Assertions.assertEquals(expectedRelpKeyStorePassword, config.relpKeystorePassword);
        Assertions.assertEquals(expectedRelpProtocol, config.relpProtocol);
    }

    /**
     * Should throw an exception when creating configuration from file with unparseable values
     */
    @Test
    void testInvalidPropertyFile() {
        System.setProperty("properties.file", "src/test/resources/properties/invalidTLSTest.properties");
        Assertions.assertThrows(Exception.class, TLSConfig::new);
    }

    /**
     * Should successfully create an SslContext for a Server
     */
    @Test
    void testSslContext() {
        System.setProperty("properties.file", "src/test/resources/properties/TLSTest.properties");
        TLSConfig tlsConfig = new TLSConfig();
        SslContext context = Assertions.assertDoesNotThrow(tlsConfig::serverSslContext);
        Assertions.assertTrue(context.isServer());
    }
}
