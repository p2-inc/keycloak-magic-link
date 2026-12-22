/**
 * Turnstile Username+Password — CAPTCHA fails scenario.
 *
 * WireMock is configured by Java to return { success:false } for the
 * Cloudflare siteverify endpoint before this spec runs.
 *
 * A failed Turnstile check flags the authentication session (TURNSTILE_FAILED) so a
 * ConditionalTurnstileFailed subflow can apply step-up (e.g. OTP). This minimal realm configures
 * no such subflow, so a failure with otherwise-correct credentials simply completes the login. The
 * CAPTCHA result never changes the user's email-verification state.
 */

const realmBase = `${Cypress.config('baseUrl')}realms/turnstile-realm`;
const loginUrl =
  `${realmBase}/protocol/openid-connect/auth` +
  `?response_type=code&client_id=account&scope=openid` +
  `&redirect_uri=${encodeURIComponent(`${realmBase}/account`)}`;

describe('Turnstile Username Password — CAPTCHA fails', () => {

  it('completes the login without forcing email verification when CAPTCHA fails', () => {
    cy.visit(loginUrl);
    cy.get('#username').type('test@phasetwo.io');
    cy.get('#password').type('test123');
    // The Cloudflare widget does not load in the test browser, so post a token by hand; WireMock
    // decides whether siteverify accepts it.
    cy.get('input[name="cf-turnstile-response"]').invoke('val', 'test-token');
    cy.get('#kc-login').click();

    // No conditional step-up configured: the credential form is consumed and the login finishes
    // without being diverted to an email-verification (login-actions) required action.
    cy.get('#kc-login').should('not.exist');
    cy.url().should('contain', '/turnstile-realm/');
    cy.url().should('not.contain', 'login-actions');
  });
});
