package io.phasetwo.keycloak.magic.auth.model;

public class MagicLinkContinuationBean {

  private final boolean sameBrowser;
  private final String url;
  private final String key;
  private final String confirmUrl;

  public MagicLinkContinuationBean(boolean sameBrowser, String url) {
    this(sameBrowser, url, null, null);
  }

  public MagicLinkContinuationBean(boolean sameBrowser, String url, String key, String confirmUrl) {
    this.sameBrowser = sameBrowser;
    this.url = url;
    this.key = key;
    this.confirmUrl = confirmUrl;
  }

  public boolean isSameBrowser() {
    return sameBrowser;
  }

  public String getUrl() {
    return url;
  }

  /** The raw action-token key, re-submitted by the approval form to prove inbox control. */
  public String getKey() {
    return key;
  }

  /** Absolute URL the approval form POSTs to in order to confirm the waiting session. */
  public String getConfirmUrl() {
    return confirmUrl;
  }
}
