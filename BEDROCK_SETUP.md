# AWS Bedrock Setup Guide for VulnHunter

This guide explains how to configure VulnHunter to use AWS Bedrock instead of OpenAI for AI-powered vulnerability analysis.

## Prerequisites

1. **AWS Account**: You need an AWS account with Bedrock access enabled
2. **AWS Credentials**: Configured AWS credentials (via AWS CLI, environment variables, or IAM role)
3. **Bedrock Model Access**: Ensure you have access to the desired foundation models in your AWS region

## Setting Up AWS Credentials

### Option 1: AWS CLI (Recommended)
```bash
# Install AWS CLI if not already installed
pip install awscli

# Configure credentials
aws configure
# Enter your AWS Access Key ID, Secret Access Key, region, and output format
```

### Option 2: Environment Variables
```bash
export AWS_ACCESS_KEY_ID=your_access_key_id
export AWS_SECRET_ACCESS_KEY=your_secret_access_key
export AWS_REGION=us-east-1  # or your preferred region
```

### Option 3: IAM Role (for EC2 instances)
If running on an EC2 instance, attach an IAM role with Bedrock permissions.

## Enabling Bedrock Models

1. Go to the AWS Bedrock console: https://console.aws.amazon.com/bedrock/
2. Navigate to "Model access" in the left sidebar
3. Request access to the models you want to use:
   - **Anthropic Claude 3 Sonnet** (recommended)
   - **Anthropic Claude 3 Haiku** (faster, less capable)
   - **Meta Llama 2** (open source alternative)
4. Wait for approval (usually instant for most models)

## Using Bedrock with VulnHunter

### Command Line Usage

```bash
# Basic usage with Bedrock
vuln_hunter --provider bedrock --types "SQL Injection" --languages Python

# Specify a different model
vuln_hunter --provider bedrock --model anthropic.claude-3-haiku-20240307-v1:0 --types XSS

# Use a different AWS region
vuln_hunter --provider bedrock --aws-region eu-west-1 --types "Command Injection"
```

### Configuration File

Create a configuration file (`config.yaml`) with Bedrock settings:

```yaml
# AI Provider Configuration
ai_provider: bedrock
aws_region: us-east-1
bedrock_model_id: anthropic.claude-3-sonnet-20240229-v1:0

# Rest of configuration
min_confidence_threshold: 0.7
target_languages:
  - Python
  - JavaScript
target_vulnerability_types:
  - SQL Injection
  - XSS
  - Command Injection
```

Then run:
```bash
vuln_hunter --config config.yaml
```

## Available Bedrock Models

### Claude Models (Recommended)
- `anthropic.claude-3-sonnet-20240229-v1:0` - Best balance of capability and speed
- `anthropic.claude-3-haiku-20240307-v1:0` - Faster, more cost-effective
- `anthropic.claude-3-opus-20240229-v1:0` - Most capable (if available)

### Llama Models
- `meta.llama2-13b-chat-v1` - Open source alternative
- `meta.llama2-70b-chat-v1` - Larger, more capable

## Cost Considerations

AWS Bedrock pricing varies by model and region:
- **Claude 3 Sonnet**: ~$0.003 per 1K input tokens, $0.015 per 1K output tokens
- **Claude 3 Haiku**: ~$0.00025 per 1K input tokens, $0.00125 per 1K output tokens
- **Llama 2**: Lower cost but potentially less accurate

Monitor your usage in the AWS Bedrock console to manage costs.

## Testing Your Setup

Run the provided test script to verify Bedrock is configured correctly:

```bash
python test_bedrock.py
```

Expected output:
```
✅ Bedrock configuration is valid
🔄 Testing Bedrock completion...
✅ Bedrock response:
[AI response about SQL injection types]
```

## Troubleshooting

### "No credentials found" Error
- Ensure AWS credentials are properly configured
- Check `aws sts get-caller-identity` returns your AWS account info

### "Access denied" Error
- Verify you have requested and received access to the model in Bedrock console
- Check your IAM user/role has the `bedrock:InvokeModel` permission

### "Model not found" Error
- Ensure the model ID is correct and available in your region
- Check the Bedrock console for available models in your region

### Region-Specific Issues
- Not all models are available in all regions
- Use `us-east-1` or `us-west-2` for the widest model selection

## IAM Policy Example

Minimal IAM policy for Bedrock access:

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "bedrock:InvokeModel",
                "bedrock:InvokeModelWithResponseStream"
            ],
            "Resource": [
                "arn:aws:bedrock:*::foundation-model/*"
            ]
        }
    ]
}
```

## Performance Comparison

| Provider | Model | Speed | Accuracy | Cost |
|----------|-------|-------|----------|------|
| OpenAI | GPT-4 Turbo | Medium | High | $$$ |
| Bedrock | Claude 3 Sonnet | Fast | High | $$ |
| Bedrock | Claude 3 Haiku | Very Fast | Medium-High | $ |
| Bedrock | Llama 2 70B | Medium | Medium | $ |

## Best Practices

1. **Start with Claude 3 Haiku** for initial scans to minimize costs
2. **Use Claude 3 Sonnet** for detailed analysis of high-confidence vulnerabilities
3. **Set appropriate confidence thresholds** to reduce false positives
4. **Monitor AWS CloudWatch** for usage metrics and costs
5. **Use caching** to avoid redundant API calls

## Support

For issues specific to Bedrock integration:
1. Check AWS Bedrock service health
2. Review CloudTrail logs for API call details
3. Open an issue on GitHub with the `bedrock` label

For general VulnHunter issues, see the main troubleshooting guide.