package io.phasetwo.keycloak.magic.service;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** A browser reduced to what a login flow needs: a cookie jar, redirects and form buttons. */
final class LoginFlowBrowser {

  /** Where the tests' clients are redirected to; this redirect is reported, not followed. */
  static final String REDIRECT_URI = "http://localhost/callback";

  private LoginFlowBrowser() {}

  /** Where a request chain ended: on a page, or on a redirect back to the client. */
  static final class Step {
    final String body;
    final String location;

    Step(String body, String location) {
      this.body = body;
      this.location = location;
    }

    /** Whether the page names the account; the template encodes the {@code @} of an address. */
    boolean names(String email) {
      return body != null && body.replace("&#64;", "@").contains(email);
    }

    boolean shows(String formId) {
      return body != null && body.contains("id=\"" + formId + "\"");
    }

    /** The authorization code, if the chain ended at the client with one. */
    String code() throws Exception {
      return location == null
          ? null
          : AbstractLoginTokenApiTest.extractQueryParam(location, "code");
    }

    @Override
    public String toString() {
      return location != null
          ? "redirect to " + location
          : "page " + (body == null ? "<none>" : body.replaceAll("\\s+", " "));
    }
  }

  /**
   * One cookie jar. Follows Keycloak's redirects, but never the one back to the client.
   *
   * <p>The jar is kept by hand: Keycloak marks its cookies {@code Secure} on localhost, which a
   * browser sends back over plain HTTP to localhost and {@link java.net.CookieManager} does not.
   * All requests of a test go to one realm, so cookie paths are not evaluated.
   */
  static final class Browser {
    private final Map<String, String> cookies = new LinkedHashMap<>();
    private final HttpClient http =
        HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    private HttpRequest withCookies(HttpRequest.Builder request) {
      if (!cookies.isEmpty()) {
        request.header(
            "Cookie",
            cookies.entrySet().stream()
                .map(cookie -> cookie.getKey() + "=" + cookie.getValue())
                .collect(Collectors.joining("; ")));
      }
      return request.build();
    }

    private void remember(HttpResponse<?> response) {
      for (String header : response.headers().allValues("Set-Cookie")) {
        String[] parts = header.split(";");
        int equals = parts[0].indexOf('=');
        String name = parts[0].substring(0, equals).trim();
        String value = parts[0].substring(equals + 1).trim();
        boolean expired =
            value.isEmpty()
                || Arrays.stream(parts)
                    .map(part -> part.trim().toLowerCase(Locale.ROOT))
                    .anyMatch(
                        part ->
                            part.equals("max-age=0")
                                || part.startsWith("expires=thu, 01 jan 1970"));
        if (expired) {
          cookies.remove(name);
        } else {
          cookies.put(name, value);
        }
      }
    }

    Step open(String url) throws Exception {
      return follow(HttpRequest.newBuilder().uri(URI.create(url)).GET());
    }

    /** Presses the button with the given {@code action} value on the form of {@code page}. */
    Step submit(Step page, String formId, String action) throws Exception {
      assertTrue(page.shows(formId), "form '" + formId + "' expected, but got: " + page);
      Matcher form =
          Pattern.compile("<form[^>]*id=\"" + formId + "\"[^>]*action=\"([^\"]+)\"")
              .matcher(page.body);
      assertTrue(form.find(), "form action not found in: " + page);
      return follow(
          HttpRequest.newBuilder()
              .uri(URI.create(form.group(1).replace("&amp;", "&")))
              .header("Content-Type", "application/x-www-form-urlencoded")
              .POST(HttpRequest.BodyPublishers.ofString("action=" + action)));
    }

    private Step follow(HttpRequest.Builder first) throws Exception {
      HttpRequest.Builder next = first;
      StringBuilder chain = new StringBuilder();
      for (int hop = 0; hop < 10; hop++) {
        HttpRequest request = withCookies(next);
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
        remember(response);
        String location = response.headers().firstValue("Location").orElse(null);
        chain.append(
            String.format(
                "%n  %s %s -> %d %s",
                request.method(), request.uri(), response.statusCode(), location));
        if (response.statusCode() >= 300 && response.statusCode() < 400 && location != null) {
          if (location.startsWith(REDIRECT_URI)) {
            return new Step(null, location);
          }
          next = HttpRequest.newBuilder().uri(request.uri().resolve(location)).GET();
          continue;
        }
        assertTrue(response.statusCode() < 500, "server error:" + chain + "\n" + response.body());
        return new Step(response.body(), null);
      }
      throw new AssertionError("too many redirects:" + chain);
    }

    /** Whether this browser holds a Keycloak identity cookie. */
    boolean isSignedIn() {
      return cookies.containsKey("KEYCLOAK_IDENTITY");
    }
  }
}
