@echo off
echo Initializing Git repository...
git init
echo Adding files...
git add .
echo Committing...
git commit -m "Initial commit: RAG Security Scanner"
echo Please enter your GitHub username:
set /p github_user=
echo Please enter your GitHub repository name:
set /p github_repo=
echo Adding remote origin...
git remote add origin https://github.com/%github_user%/%github_repo%.git
echo Pushing to GitHub...
git branch -M main
git push -u origin main
echo Done!
pause
