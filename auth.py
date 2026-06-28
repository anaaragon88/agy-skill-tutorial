import os
from google.oauth2 import id_token
from google.auth.transport import requests
from google_auth_oauthlib.flow import Flow

# Configuration (normally loaded from environment or client_secrets.json)
CLIENT_SECRETS_FILE = os.getenv("GOOGLE_CLIENT_SECRETS_FILE", "client_secrets.json")
SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/userinfo.email"
]

def get_google_auth_flow(redirect_uri: str) -> Flow:
    """Creates and returns the Google OAuth2 flow object."""
    return Flow.from_client_secrets_file(
        CLIENT_SECRETS_FILE,
        scopes=SCOPES,
        redirect_uri=redirect_uri
    )

def get_authorization_url(redirect_uri: str) -> tuple[str, str]:
    """Generates the authorization URL and state for Google Login.
    
    Returns:
        A tuple containing (authorization_url, state).
    """
    flow = get_google_auth_flow(redirect_uri)
    authorization_url, state = flow.authorization_url(
        access_type='offline',
        include_granted_scopes='true'
    )
    return authorization_url, state

def login(redirect_uri: str, authorization_response: str, state: str) -> dict:
    """Handles the OAuth2 callback, fetches the token, and verifies the user's identity.
    
    Args:
        redirect_uri: The redirect URI configured for the OAuth2 client.
        authorization_response: The full URL of the authorization response callback.
        state: The state parameter to verify the callback.
        
    Returns:
        A dictionary containing the verified user details.
    """
    flow = get_google_auth_flow(redirect_uri)
    flow.fetch_token(authorization_response=authorization_response)
    
    credentials = flow.credentials
    
    # Verify the ID token to retrieve user details
    id_info = id_token.verify_oauth2_token(
        credentials.id_token,
        requests.Request(),
        credentials.client_id
    )
    
    return {
        "google_id": id_info.get("sub"),
        "email": id_info.get("email"),
        "name": id_info.get("name"),
        "picture": id_info.get("picture"),
        "email_verified": id_info.get("email_verified")
    }
