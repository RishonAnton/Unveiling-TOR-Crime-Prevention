# Git Setup Instructions

## Prerequisites
1. **Install Git** (if not already installed):
   - Download from: https://git-scm.com/download/win
   - Or use: `winget install Git.Git`

2. **Verify Git installation**:
   ```powershell
   git --version
   ```

## Push to GitHub Repository

### Step 1: Initialize Git Repository
```powershell
git init
```

### Step 2: Add Remote Repository
```powershell
git remote add origin https://github.com/RishonAnton/TN-Police-Hackathon-Unveiling-TOR-.git
```

### Step 3: Add All Files
```powershell
git add .
```

### Step 4: Create Initial Commit
```powershell
git commit -m "Initial commit: TOR Metadata Correlation System - Hackathon Project"
```

### Step 5: Set Branch Name (if needed)
```powershell
git branch -M main
```

### Step 6: Push to GitHub
```powershell
git push -u origin main
```

**Note**: You'll be prompted for GitHub credentials. Use:
- **Username**: Your GitHub username
- **Password**: Use a Personal Access Token (not your password)
  - Generate token: https://github.com/settings/tokens
  - Select scope: `repo`

## Alternative: Using GitHub CLI (gh)

If you have GitHub CLI installed:
```powershell
gh auth login
gh repo create TN-Police-Hackathon-Unveiling-TOR- --public --source=. --remote=origin --push
```

## Troubleshooting

### If remote already exists:
```powershell
git remote set-url origin https://github.com/RishonAnton/TN-Police-Hackathon-Unveiling-TOR-.git
```

### If you need to force push (be careful!):
```powershell
git push -u origin main --force
```

### Check remote URL:
```powershell
git remote -v
```

## What Gets Pushed

✅ **Included**:
- All source code (`.py` files)
- Configuration files (`requirements.txt`, `README.md`)
- Project structure
- Small data files (synthetic data samples)

❌ **Excluded** (via `.gitignore`):
- Large data files (consensus CSVs, correlation CSVs)
- Virtual environment (`.venv/`)
- Python cache (`__pycache__/`)
- Generated reports (PDFs)
- IDE files

## After Pushing

1. **Verify on GitHub**: Visit https://github.com/RishonAnton/TN-Police-Hackathon-Unveiling-TOR-
2. **Add README badges** (optional)
3. **Create releases** for major milestones
4. **Add collaborators** if working in a team

