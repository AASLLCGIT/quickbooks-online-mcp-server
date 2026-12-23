import { describe, it, expect, jest } from "@jest/globals";
import OAuthClient from "intuit-oauth";

// package.json overrides intuit-oauth's `query-string` with `qs`, because every
// CommonJS release of query-string depends on a vulnerable decode-uri-component
// and the patched releases are ESM-only, which intuit-oauth cannot require().
// These tests run the REAL intuit-oauth package (no network) so that a change to
// that override which breaks the QuickBooks sign-in flow fails here.

function makeClient(): any {
  return new OAuthClient({
    clientId: "client-id",
    clientSecret: "client-secret",
    environment: "sandbox",
    redirectUri: "http://localhost:8000/callback",
  });
}

describe("intuit-oauth with the query-string override", () => {
  it("builds the authorize URL with correctly encoded parameters", () => {
    const uri = new URL(
      makeClient().authorizeUri({
        scope: ["com.intuit.quickbooks.accounting", "openid"],
        state: "a b&c=d",
      })
    );

    expect(Object.fromEntries(uri.searchParams)).toEqual({
      response_type: "code",
      redirect_uri: "http://localhost:8000/callback",
      client_id: "client-id",
      scope: "com.intuit.quickbooks.accounting openid",
      state: "a b&c=d",
    });
  });

  it("reads code, realmId and state from the callback URL", async () => {
    const client = makeClient();
    const getTokenRequest = jest.fn(async (_request: any) => ({
      json: { access_token: "access", refresh_token: "refresh" },
    }));
    client.getTokenRequest = getTokenRequest;

    await client.createToken("/callback?code=AB%2B1%2F2&state=a%20b&realmId=12345");

    expect(getTokenRequest.mock.calls[0][0].data).toEqual({
      grant_type: "authorization_code",
      code: "AB+1/2",
      redirect_uri: "http://localhost:8000/callback",
    });
    expect(client.token.realmId).toBe("12345");
    expect(client.token.state).toBe("a b");
  });
});
