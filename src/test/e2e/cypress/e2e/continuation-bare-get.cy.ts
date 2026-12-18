import {mailhogBaseUrl, testRealmLoginUri} from '../fixtures/uri';

/**
 * Security tests for the magic link continuation (cross-device) flow.
 *
 * The emailed link is fetched by mail scanners, link-preview bots and unwitting clicks, so a bare GET
 * must not confirm the waiting login — otherwise an attacker who initiated the login and parked on the
 * waiting page would be logged in as the inbox owner. Confirmation requires an explicit approval: the
 * GET renders an approval page whose form POSTs the token key (proof of inbox control) to the confirm
 * endpoint. Both halves are asserted here.
 */
describe('Magic link continuation — approval required', () => {
    it('a bare GET of the emailed link by a stranger does not confirm the waiting session', () => {
        cy.request('DELETE', mailhogBaseUrl + '/api/v1/messages');
        cy.intercept('GET', '**/magic-link-continuation/*/*/status').as('status');

        cy.visit(testRealmLoginUri);
        cy.get('#username').type('testuser@phasetwo.io');
        cy.get('#kc-login').click();
        cy.get('#mlc-status', {timeout: 15000}).should('contain.text', 'Waiting for confirmation');

        cy.wait('@status').then(({request, response}) => {
            expect(response.statusCode).to.equal(200);
            expect(response.body.state).to.equal('pending');
            const statusUrl = request.url;

            cy.wrap(null)
                .then(() => fetchContinuationLink('testuser@phasetwo.io'))
                .then((link) => {
                    // A third party opens the link: a bare GET, no shared auth-session cookie.
                    cy.clearCookies();
                    cy.request({url: link, followRedirect: true, failOnStatusCode: false});

                    cy.request({url: statusUrl, failOnStatusCode: false}).then((res) => {
                        expect(
                            res.body.state,
                            'a third-party GET of the emailed link must not confirm the login',
                        ).to.not.equal('confirmed');
                    });
                });
        });
    });

    it('approving on the emailed page confirms the waiting session', () => {
        cy.request('DELETE', mailhogBaseUrl + '/api/v1/messages');
        cy.intercept('GET', '**/magic-link-continuation/*/*/status').as('status');

        cy.visit(testRealmLoginUri);
        cy.get('#username').type('testuser@phasetwo.io');
        cy.get('#kc-login').click();
        cy.get('#mlc-status', {timeout: 15000}).should('contain.text', 'Waiting for confirmation');

        cy.wait('@status').then(({request}) => {
            const statusUrl = request.url;
            cy.wrap(null)
                .then(() => fetchContinuationLink('testuser@phasetwo.io'))
                .then((link) => {
                    // Opening the link shows an approval page; submitting it POSTs the key to confirm.
                    cy.visit(link);
                    cy.get('#kc-approve').click();

                    cy.request(statusUrl).then((res) => {
                        expect(
                            res.body.state,
                            'approving the sign-in must confirm the waiting session',
                        ).to.equal('confirmed');
                    });
                });
        });
    });
});

function fetchContinuationLink(toEmail: string) {
    return cy
        .request({method: 'GET', url: mailhogBaseUrl + '/api/v2/messages', retryOnStatusCodeFailure: true})
        .then((res) => {
            const messages = res.body.items;
            const mail = messages.find((msg: any) => {
                const to = msg.To.map((t: any) => t.Mailbox + '@' + t.Domain);
                return to.includes(toEmail);
            });
            expect(mail, 'continuation email').to.exist;
            const body = mail.Content.Body as string;
            const links = body.match(/https?:\/\/[^\s"]+/g) || [];
            const actionLink = links.find((l) => l.includes('login-actions') || l.includes('key=')) || links[0];
            expect(actionLink, 'continuation link').to.not.be.undefined;
            return actionLink;
        });
}
