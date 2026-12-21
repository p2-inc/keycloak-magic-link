package io.phasetwo.keycloak.magic.auth;

public class EmailOtpMessages {
  public static final String ACCOUNT_TEMPORARILY_DISABLED_EMAIL_OTP =
      "accountTemporarilyDisabledMessageEmailOtp";
  public static final String ACCOUNT_PERMANENTLY_DISABLED_EMAIL_OTP =
      "accountPermanentlyDisabledMessageEmailOtp";
  public static final String TOO_MANY_OTP_ATTEMPTS = "tooManyAccessCodeAttemptsEmailOtp";
  public static final String RESEND_COOLDOWN = "resendCooldownEmailOtp";
  public static final String TOO_MANY_RESENDS = "tooManyResendsEmailOtp";
}
