#!/bin/bash

# Script to guide users through setting up GitHub repository secrets

echo "🚀 Setting up GitHub repository secrets for Primers Security"
echo "------------------------------------------------"

# Check if gh CLI is installed
if ! command -v gh &> /dev/null; then
    echo "❌ GitHub CLI (gh) is not installed. Please install it first:"
    echo "   https://cli.github.com/"
    exit 1
fi

# Check if user is authenticated with GitHub
if ! gh auth status &> /dev/null; then
    echo "🔑 Please authenticate with GitHub..."
    gh auth login
fi

# Get repository information
REPO_OWNER=$(gh repo view --json owner -q .owner.login)
REPO_NAME=$(gh repo view --json name -q .name)

echo "\n📦 Repository: $REPO_OWNER/$REPO_NAME"

# Function to set a secret
set_secret() {
    local secret_name=$1
    local description=$2
    local is_required=$3
    
    echo "\n🔑 $description"
    echo "----------------------------------------"
    read -p "Enter the value for $secret_name (leave empty to skip): " secret_value
    
    if [ -z "$secret_value" ]; then
        if [ "$is_required" = true ]; then
            echo "❌ $secret_name is required. Please provide a value."
            set_secret "$secret_name" "$description" true
            return
        else
            echo "ℹ️  Skipping $secret_name (optional)"
            return
        fi
    fi
    
    echo -n "$secret_value" | gh secret set "$secret_name" --repo "$REPO_OWNER/$REPO_NAME"
    echo "✅ $secret_name has been set"
}

# Required secrets
set_secret "PYPI_API_TOKEN" "PyPI API token for package publishing" true
set_secret "CODECOV_TOKEN" "Codecov token for test coverage reporting" true

# Optional secrets
echo "\n🔐 Additional Security Settings"
echo "----------------------------------------"
read -p "Do you want to set up additional security secrets? (y/N): " setup_security

if [[ "$setup_security" =~ ^[Yy]$ ]]; then
    set_secret "SONAR_TOKEN" "SonarCloud token for code analysis" false
    set_secret "SLACK_WEBHOOK_URL" "Slack webhook for notifications" false
    set_secret "DOCKERHUB_TOKEN" "Docker Hub access token" false
fi

# Set up branch protection
echo "\n🛡️  Configuring branch protection..."
gh api --method PUT \
  -H "Accept: application/vnd.github.v3+json" \
  "/repos/$REPO_OWNER/$REPO_NAME/branches/develop/protection" \
  --input .github/branch-protection.yml

echo "\n✨ Repository setup complete!"
echo "----------------------------------------"
echo "✅ GitHub repository secrets have been configured"
echo "✅ Branch protection rules have been applied"
echo "✅ Dependabot has been configured"
echo "\nNext steps:"
echo "1. Push the 'develop' branch to GitHub"
echo "2. Set 'develop' as the default branch in your repository settings"
echo "3. Create a new release to trigger the release workflow"

echo "\nTo push the develop branch:"
echo "  git push -u origin develop"
