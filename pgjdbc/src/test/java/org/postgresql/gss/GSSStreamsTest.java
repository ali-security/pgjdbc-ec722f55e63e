/*
 * Copyright (c) 2026, PostgreSQL Global Development Group
 * See the LICENSE file in the project root for more information.
 */

package org.postgresql.gss;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.ietf.jgss.GSSContext;
import org.ietf.jgss.MessageProp;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * GSS encrypted streams must reject tokens that the GSS layer reports as replayed, reordered,
 * missing or not encrypted, and must never send a token without confidentiality.
 */
class GSSStreamsTest {

  /**
   * What the fake context reports in the MessageProp when it unwraps a token.
   */
  private enum TokenState {
    OK, DUPLICATE, OLD, UNSEQ, GAP, NOT_ENCRYPTED
  }

  /**
   * Fake GSS context: wrap and unwrap copy the bytes and set the MessageProp flags the way a real
   * mechanism does, so the tests need neither Kerberos nor a database.
   */
  private static final class FakeGssContext implements InvocationHandler {
    TokenState unwrapState = TokenState.OK;
    boolean wrapWithoutPrivacy;
    final List<Boolean> wrapRequestedPrivacy = new ArrayList<>();

    GSSContext proxy() {
      return (GSSContext) Proxy.newProxyInstance(GSSStreamsTest.class.getClassLoader(),
          new Class<?>[]{GSSContext.class}, this);
    }

    @Override
    public Object invoke(Object proxy, Method method, Object[] args) {
      String name = method.getName();
      if ("wrap".equals(name) && args != null && args.length == 4) {
        MessageProp prop = (MessageProp) args[3];
        wrapRequestedPrivacy.add(prop.getPrivacy());
        if (wrapWithoutPrivacy) {
          // A mechanism that cannot provide confidentiality signs the token only.
          prop.setPrivacy(false);
        }
        return copy(args);
      }
      if ("unwrap".equals(name) && args != null && args.length == 4) {
        MessageProp prop = (MessageProp) args[3];
        prop.setPrivacy(unwrapState != TokenState.NOT_ENCRYPTED);
        prop.setSupplementaryStates(
            unwrapState == TokenState.DUPLICATE,
            unwrapState == TokenState.OLD,
            unwrapState == TokenState.UNSEQ,
            unwrapState == TokenState.GAP,
            0, null);
        return copy(args);
      }
      if ("hashCode".equals(name)) {
        return System.identityHashCode(proxy);
      }
      if ("equals".equals(name)) {
        return args != null && proxy == args[0];
      }
      if ("toString".equals(name)) {
        return "FakeGssContext";
      }
      throw new UnsupportedOperationException(name);
    }

    private static byte[] copy(Object[] args) {
      byte[] in = (byte[]) args[0];
      int off = (Integer) args[1];
      int len = (Integer) args[2];
      return Arrays.copyOfRange(in, off, off + len);
    }
  }

  private static byte[] frame(byte[] token) {
    byte[] framed = new byte[4 + token.length];
    framed[0] = (byte) (token.length >>> 24);
    framed[1] = (byte) (token.length >>> 16);
    framed[2] = (byte) (token.length >>> 8);
    framed[3] = (byte) token.length;
    System.arraycopy(token, 0, framed, 4, token.length);
    return framed;
  }

  private static final byte[] PAYLOAD = "SELECT 1".getBytes(StandardCharsets.UTF_8);

  private static IOException readRejected(TokenState state) {
    FakeGssContext context = new FakeGssContext();
    context.unwrapState = state;
    GSSInputStream in = new GSSInputStream(new ByteArrayInputStream(frame(PAYLOAD)),
        context.proxy(), new MessageProp(0, true));
    byte[] buf = new byte[PAYLOAD.length];
    return assertThrows(IOException.class, () -> in.read(buf, 0, buf.length),
        () -> "a token unwrapped with state " + state + " must be rejected");
  }

  /**
   * Reads one token; whether the input stream rejects it is checked by the read tests, here only
   * its side effect on the shared MessageProp matters.
   */
  private static void readIgnoringFailure(GSSInputStream in) {
    byte[] buf = new byte[PAYLOAD.length];
    try {
      in.read(buf, 0, buf.length);
    } catch (IOException ignored) {
      // expected with the fix
    }
  }

  @Test
  void readAcceptsInSequenceEncryptedToken() throws IOException {
    FakeGssContext context = new FakeGssContext();
    GSSInputStream in = new GSSInputStream(new ByteArrayInputStream(frame(PAYLOAD)),
        context.proxy(), new MessageProp(0, true));
    byte[] buf = new byte[PAYLOAD.length];
    assertEquals(PAYLOAD.length, in.read(buf, 0, buf.length));
    assertArrayEquals(PAYLOAD, buf);
  }

  @Test
  void readRejectsReplayedToken() {
    IOException e = readRejected(TokenState.DUPLICATE);
    assertTrue(e.getMessage().contains("out of sequence"), e.getMessage());
  }

  @Test
  void readRejectsOldToken() {
    IOException e = readRejected(TokenState.OLD);
    assertTrue(e.getMessage().contains("out of sequence"), e.getMessage());
  }

  @Test
  void readRejectsReorderedToken() {
    IOException e = readRejected(TokenState.UNSEQ);
    assertTrue(e.getMessage().contains("out of sequence"), e.getMessage());
  }

  @Test
  void readRejectsTokenAfterGap() {
    IOException e = readRejected(TokenState.GAP);
    assertTrue(e.getMessage().contains("out of sequence"), e.getMessage());
  }

  @Test
  void readRejectsUnencryptedToken() {
    IOException e = readRejected(TokenState.NOT_ENCRYPTED);
    assertTrue(e.getMessage().contains("not encrypted"), e.getMessage());
  }

  @Test
  void readDoesNotReturnReplayedData() throws IOException {
    FakeGssContext context = new FakeGssContext();
    byte[] first = "first".getBytes(StandardCharsets.UTF_8);
    byte[] wire = new byte[2 * (4 + first.length)];
    System.arraycopy(frame(first), 0, wire, 0, 4 + first.length);
    // An attacker replays the same token a second time.
    System.arraycopy(frame(first), 0, wire, 4 + first.length, 4 + first.length);
    GSSInputStream in = new GSSInputStream(new ByteArrayInputStream(wire), context.proxy(),
        new MessageProp(0, true));
    byte[] buf = new byte[first.length];
    assertEquals(first.length, in.read(buf, 0, buf.length));
    assertArrayEquals(first, buf);

    context.unwrapState = TokenState.DUPLICATE;
    byte[] replayed = new byte[first.length];
    assertThrows(IOException.class, () -> in.read(replayed, 0, replayed.length));
    assertArrayEquals(new byte[first.length], replayed, "replayed data must not be delivered");
  }

  @Test
  void writeRequestsConfidentialityForEveryToken() throws IOException {
    FakeGssContext context = new FakeGssContext();
    ByteArrayOutputStream wire = new ByteArrayOutputStream();
    GSSOutputStream out = new GSSOutputStream(wire, context.proxy(), new MessageProp(0, true), 16);
    out.write(PAYLOAD);
    out.flush();
    out.write(PAYLOAD);
    out.flush();
    assertEquals(Arrays.asList(true, true), context.wrapRequestedPrivacy);
    assertEquals(2 * (4 + PAYLOAD.length), wire.size());
  }

  @Test
  void writeKeepsConfidentialityAfterUnencryptedIncomingToken() throws IOException {
    // PGStream hands the same MessageProp to both streams. An unencrypted token from the server
    // must not switch the client's outgoing tokens to integrity only.
    FakeGssContext context = new FakeGssContext();
    GSSContext gssContext = context.proxy();
    MessageProp shared = new MessageProp(0, true);
    GSSInputStream in = new GSSInputStream(new ByteArrayInputStream(frame(PAYLOAD)), gssContext,
        shared);
    ByteArrayOutputStream wire = new ByteArrayOutputStream();
    GSSOutputStream out = new GSSOutputStream(wire, gssContext, shared, 16);

    context.unwrapState = TokenState.NOT_ENCRYPTED;
    readIgnoringFailure(in);

    out.write(PAYLOAD);
    out.flush();
    assertEquals(Arrays.asList(true), context.wrapRequestedPrivacy,
        "outgoing token must request confidentiality");
  }

  @Test
  void writeKeepsConfidentialityAfterReplayedIncomingToken() throws IOException {
    FakeGssContext context = new FakeGssContext();
    GSSContext gssContext = context.proxy();
    MessageProp shared = new MessageProp(0, true);
    GSSInputStream in = new GSSInputStream(new ByteArrayInputStream(frame(PAYLOAD)), gssContext,
        shared);
    ByteArrayOutputStream wire = new ByteArrayOutputStream();
    GSSOutputStream out = new GSSOutputStream(wire, gssContext, shared, 16);

    context.unwrapState = TokenState.DUPLICATE;
    readIgnoringFailure(in);

    out.write(PAYLOAD);
    out.flush();
    assertEquals(Arrays.asList(true), context.wrapRequestedPrivacy,
        "outgoing token must request confidentiality");
  }

  @Test
  void writeRejectsTokenWithoutConfidentiality() {
    FakeGssContext context = new FakeGssContext();
    context.wrapWithoutPrivacy = true;
    ByteArrayOutputStream wire = new ByteArrayOutputStream();
    GSSOutputStream out = new GSSOutputStream(wire, context.proxy(), new MessageProp(0, true), 16);
    IOException e = assertThrows(IOException.class, () -> {
      out.write(PAYLOAD);
      out.flush();
    });
    assertTrue(e.getMessage().contains("confidentiality"), e.getMessage());
    assertEquals(0, wire.size(), "a signed-only token must not reach the wire");
  }
}
