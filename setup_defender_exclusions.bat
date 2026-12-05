@echo off
:: Gideao Alto Test - Defender Exclusions Setup
:: Execute como Administrador (clique direito > Executar como administrador)
echo.
echo ============================================
echo  Gideao Alto Test - Exclusoes do Defender
echo ============================================
echo.

:: Exclusao da pasta do projeto
powershell -Command "Add-MpPreference -ExclusionPath 'C:\Users\fernando.silva\securityfirst\datasec-platform'"
echo [OK] Pasta do projeto excluida

:: Exclusao do processo Python
powershell -Command "Add-MpPreference -ExclusionProcess 'python.exe'"
echo [OK] Processo python.exe excluido

:: Exclusao do processo Nmap
powershell -Command "Add-MpPreference -ExclusionProcess 'nmap.exe'"
echo [OK] Processo nmap.exe excluido

:: Exclusao da pasta de dados
powershell -Command "Add-MpPreference -ExclusionPath 'C:\Users\fernando.silva\securityfirst\datasec-platform\data'"
echo [OK] Pasta de dados excluida

:: Exclusao da pasta tools
powershell -Command "Add-MpPreference -ExclusionPath 'C:\Users\fernando.silva\securityfirst\datasec-platform\tools'"
echo [OK] Pasta de ferramentas excluida

echo.
echo ============================================
echo  Exclusoes configuradas com sucesso!
echo ============================================
echo.
pause
