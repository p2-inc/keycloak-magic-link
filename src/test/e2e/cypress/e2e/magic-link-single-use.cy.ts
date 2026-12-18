import {mailhogBaseUrl, testRealmLoginUri} from '../fixtures/uri';
import {user1} from '../fixtures/users';

/**
 * Regression guard for the passwordless browser login use case: a single-use magic link
 * (ext-magic-allow-token-reuse=false) must not be redeemable a second time. This is the mitigation
 * for the reusable-by-default finding (MagicLinkReusableByDefaultProbeTest): once reuse is turned
 * off, a leaked or forwarded link is spent by the first login and cannot be replayed.
 *
 * Redemption is observed by its side effect -- the handler marks the account's email verified -- not
 * by whether the account console loads. A replay from a clean browser does not complete the console
 * login even when the link is reusable (the OIDC redirect/code exchange needs the originating
 * browser's session), so "did Personal appear" cannot tell a spent link from a reusable one. The
 * verify side effect, read back over the admin API, recurs iff the link is actually redeemed again.
 * This should PASS today (reuse disabled); with reuse enabled the replay would re-verify and fail.
 */
describe('Magic link single use (reuse disabled)', () => {
    it('a single-use magic link cannot be redeemed a second time', () => {
        const base = Cypress.config('baseUrl'); // ends with '/'
        const adminUser = Cypress.env('adminUser');
        const adminPassword = Cypress.env('adminPassword');

        cy.request('DELETE', mailhogBaseUrl + '/api/v1/messages');

        // An admin token, to reset the verify side effect between redemptions and to read it back.
        cy.request({
            method: 'POST',
            url: base + 'realms/master/protocol/openid-connect/token',
            form: true,
            body: {grant_type: 'password', client_id: 'admin-cli', username: adminUser, password: adminPassword},
        }).then((tok) => {
            const authHeader = {Authorization: 'Bearer ' + tok.body.access_token};

            cy.request({
                url: base + 'admin/realms/test-realm/users?email=' + encodeURIComponent(user1.email),
                headers: authHeader,
            }).then((res) => {
                const userId = res.body[0].id;

                cy.visit(testRealmLoginUri);
                cy.get('#username').type(user1.username);
                cy.get('#kc-login').click();
                cy.contains('Check your email, and click on the link to log in!');

                cy.wrap(null)
                    .then(() => fetchLoginEmail(user1.username))
                    .then((mail) => {
                        const link = extractLoginLink(mail.Content.Body);

                        // First use completes the login in the ORIGINATING browser -- this both logs in
                        // and marks the single-use token spent.
                        cy.visit(link);
                        cy.contains('Personal');

                        // Control: the first use redeemed the link -- the handler marked the email
                        // verified. Proves redemption has an observable side effect, so the spend-check
                        // below is meaningful rather than passing because the GET never redeemed at all.
                        cy.request({url: base + 'admin/realms/test-realm/users/' + userId, headers: authHeader}).then(
                            (r) => {
                                expect(
                                    r.body.emailVerified,
                                    'control: the first use of the link redeems it (email marked verified)',
                                ).to.equal(true);
                            },
                        );

                        // Reset the observable side effect, then replay the SAME link from a clean browser.
                        cy.request({
                            method: 'PUT',
                            url: base + 'admin/realms/test-realm/users/' + userId,
                            headers: authHeader,
                            body: {email: user1.email, emailVerified: false},
                        });
                        cy.clearCookies();
                        cy.request({url: link, failOnStatusCode: false});

                        // Single use: the spent link must not redeem a second time, so the side effect
                        // must not recur. A reusable link WOULD re-verify here.
                        cy.request({url: base + 'admin/realms/test-realm/users/' + userId, headers: authHeader}).then(
                            (r) => {
                                expect(
                                    r.body.emailVerified,
                                    'a single-use magic link must not be redeemable a second time',
                                ).to.equal(false);
                            },
                        );
                    });
            });
        });
    });
});

function fetchLoginEmail(toEmail) {
    return cy
        .request({method: 'GET', url: mailhogBaseUrl + '/api/v2/messages', retryOnStatusCodeFailure: true})
        .then((res) => {
            const mail = res.body.items.find((msg) => {
                const to = msg.To.map((t) => t.Mailbox + '@' + t.Domain);
                const subject = msg.Content.Headers.Subject?.[0] || '';
                return to.includes(toEmail) && subject.includes('Log in to Test Realm Display Name');
            });
            expect(mail, 'login email').to.exist;
            return mail;
        });
}

function extractLoginLink(body) {
    const links = body.match(/https?:\/\/[^\s"]+/g);
    expect(links, 'login links').to.not.be.empty;
    return links[0];
}
