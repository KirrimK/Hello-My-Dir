<#
    THIS MODULE CONTAINS FUNCTIONS ONLY USABLE BY HELLO MY DIR TO HARDEN A DIRECTORY.
#>
#region DOMAIN JOIN DELEGATION
Function Deploy-DomainJoinDelegation {
    <#
        .SYNOPSIS
        Allow a specific service account to join a computer to the domain.

        .DESCRIPTION
        Once the domain has been hardened, you can not join a computer to it if you do use an account member of "Protected Users".
        To circumvent this limitation, a sevice account will be created with the only permission to create a computer object in default location (CN=Computers).
        A group will also be created to manage delegation rights (and not assign this to a user object).

        .NOTES
        Version 01.02.00 (2026/11/27 - Create DLGUSER01 with AES-128 & AES-256)
    #>
    Param()
    
    #region INIT FUNCTION
    Test-EventLog | Out-Null
    $callStack = Get-PSCallStack
    $CalledBy = ($CallStack[1].Command -split '\.')[0]
    $ExitLevel = 'INFO'
    $DbgLog = @('START: Deploy-DomainJoinDelegation',' ',"Called by: $($CalledBy)",' ')
    $RunSetup = Get-XmlContent .\Configuration\RunSetup.xml
    #endregion

    #region CREATE GROUP
    #Create the new group for delegation puprose (it will be safe to rename it later, if needed)
    $GroupName = $RunSetup.Configuration.ADObjects.Groups.DomainJoin
    $isPresent = Get-AdObject -LdapFilter "(&(ObjectClass=group)(SamAccountName=$GroupName))"
    if ($null -eq $isPresent) 
    {
        Try 
        {
            [void](New-ADGroup -Description "Group to join a computer to the domain (allowed to create the object)" `
                               -DisplayName $GroupName -GroupCategory Security -GroupScope DomainLocal `
                               -Name $GroupName -SamAccountName $GroupName)
            $DbgLog += @(' ',"Group '$GroupName' successfully created.")
        }
        Catch 
        {
            $DbgLog += @(' ',"Failed to create the group '$GroupName'!","Error: $($_.ToString())")
            $ExitLevel = 'Error'
        }
    }
    Else 
    {
        $DbgLog += @(' ',"Group '$GroupName' already exist (no change).")
    }
    #endregion

    #region CREATE USER
    $randomSMpwd = New-LurchPassphrase
    $UserName = $RunSetup.Configuration.ADObjects.Users.DomainJoin
    $isPresent = Get-AdObject -LdapFilter "(&(ObjectClass=user)(SamAccountName=$UserName))"
    if ($null -eq $isPresent) 
    {
        Try 
        {
            [void](New-ADUser -Description "DLGUSER01 - Delegated User (domain joining)" `
                              -Name $UserName -DisplayName $UserName `
                              -SamAccountName $UserName -accountNotDelegated 1 `
                              -AccountPassword  (ConvertTo-SecureString -AsPlainText $randomSMpwd -Force) `
                              -Enabled 1 -GivenName "Delegate" -Surname "USER 01" -KerberosEncryptionType AES128,AES256 `
                              -TrustedForDelegation 0 -UserPrincipalName "$Username@$((Get-AdDomain).DnsRoot)")
            $DbgLog += @(' ',"User '$Username' successfully created.")

            # Show password to user
            Add-Type -AssemblyName System.Windows.Forms
            [void]([System.Windows.Forms.MessageBox]::Show("$($UserName) password: $($randomSMpwd)","Warning"))
        }
        Catch 
        {
            $DbgLog += @(' ',"Failed to create the user '$UserName'!","Error: $($_.ToString())")
            $ExitLevel = 'Error'
        }
    }
    Else 
    {
        $DbgLog += @(' ',"User '$UserName' already exist (no change).")
    }
    #endregion

    #region ADD USER TO GROUPS
    $psoXml = Get-XmlContent .\Configuration\DomainSettings.xml
    $GroupList = @((Select-Xml $psoXml -XPath "//*/PSO[@Ref='PsoSvcStd']" | Select-Object -ExpandProperty Node).Name, $GroupName)

    foreach ($Group in $GroupList) 
    {
        $isMember = (Get-AdGroupMember $Group).SamAccountName -contains $UserName
        if ($isMember) 
        {
            $DbgLog += @(' ',"User $Username is already member of $Group.")
        }
        Else 
        {
            Try 
            {
                [void](Add-AdGroupMember -Identity $Group -Members $UserName -ErrorAction Stop)
                $DbgLog += @(' ',"User $Username has been added to the group $group.")
            }
            Catch 
            {
                $DbgLog += @(' ',"Failed to add $Username to the group $group!","Error: $($_.ToString())")
                $ExitLevel = "Error"
            }
        }
    }
    #endregion

    #region SET DELEGATION
    $Container = (Get-ADDomain).ComputersContainer
    Try 
    {
        $RootDSE  = Get-ADRootDSE
        $SchemaNC = $RootDSE.SchemaNamingContext

        function Get-SchemaGuid ($LdapName) {
            $obj = Get-ADObject -SearchBase $SchemaNC -Filter "lDAPDisplayName -eq '$LdapName'" -Properties schemaIDGUID
            if (-not $obj) { throw "Schema attribute/class not found: $LdapName" }
            return [Guid]$obj.schemaIDGUID
        }

        function Get-ExtendedRightGuid ($RightsGuid) {
            return [Guid]$RightsGuid
        }

        $ComputerClassGuid = Get-SchemaGuid "computer"
        $WildcardGuid = New-Object Guid 00000000-0000-0000-0000-000000000000

        $group = Get-ADGroup $GroupName
        $SID = New-Object System.Security.Principal.SecurityIdentifier $($group.SID)
        $identity = [System.Security.Principal.IdentityReference] $SID
        $type = [System.Security.AccessControl.AccessControlType] "Allow"

        $acl = Get-Acl "AD:\$Container" -ErrorAction Stop

        $Attrs = @(
            "dNSHostName",
            "msDS-AdditionalSamAccountName",
            "msDS-SupportedEncryptionTypes",
            "operatingSystem",
            "operatingSystemVersion",
            "operatingSystemServicePack",
            "servicePrincipalName",
            "userAccountControl",
            "userPrincipalName"
        )

        $inheritanceTypeAll = [System.DirectoryServices.ActiveDirectorySecurityInheritance] "All"
        $inheritanceTypeDescendents = [System.DirectoryServices.ActiveDirectorySecurityInheritance] "Descendents"

        # Well-known Extended Rights & Property Set GUIDs
        $ResetPasswordGuid       = [Guid]"00299570-246d-11d0-a768-00aa006e0529" # Reset Password
        $AccountRestrictionsGuid = [Guid]"4c164200-20c0-11d0-a768-00aa006e0529" # Account Restrictions (Property Set)
        $ValidatedDnsGuid        = [Guid]"72e39547-7b18-11d1-adef-00c04fd8d5cd" # Validated write to DNS host name
        $ValidatedSpnGuid        = [Guid]"f3a64788-5306-11d1-a9c5-0000f80367c1" # Validated write to service principal name

        # 1. Create & Delete Computer Objects on This Object and Descendants
        $Acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $identity, "CreateChild,DeleteChild", $type, $ComputerClassGuid, $inheritanceTypeAll, $WildcardGuid 
        )))
        $Acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $identity, "CreateChild,DeleteChild", $type, $WildcardGuid, $inheritanceTypeDescendents, $ComputerClassGuid
        )))

        # 2. Reset Password (Descendant Computer objects)
        $Acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $identity, "ExtendedRight", $type, $ResetPasswordGuid, $inheritanceTypeDescendents, $ComputerClassGuid
        )))

        # 3. Read & Write Account Restrictions Property Set (Descendant Computer objects)
        $Acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $identity, "ReadProperty,WriteProperty", $type, $AccountRestrictionsGuid, $inheritanceTypeDescendents, $ComputerClassGuid
        )))

        # 4. Validated Writes: DNS Host Name & SPN (Descendant Computer objects)
        foreach ($vwGuid in @($ValidatedDnsGuid, $ValidatedSpnGuid)) {
            $Acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
                $identity, "Self", $type, $vwGuid, $inheritanceTypeDescendents, $ComputerClassGuid
            )))
        }

        # 5. Read & Write Specific Attributes (Descendant Computer objects)
        foreach ($attr in $Attrs) {
            $attrGuid = Get-SchemaGuid $attr
            $Acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
                $identity, "ReadProperty,WriteProperty", $type, $attrGuid, $inheritanceTypeDescendents, $ComputerClassGuid
            )))
        }

        Set-Acl -AclObject $acl -Path "AD:\$Container" -ErrorAction Stop

        $DbgLog += @(' ',"Successfully delegated rights on computer object to $GroupName at $Container.")
    }
    Catch 
    {
        $DbgLog += @(' ',"Failed to delegate rights on computer object to $GroupName at $Container!","Error: $($_.ToString())")
        $ExitLevel = "Error"
    }
    #endregion
    
    #region RETURN RESULT
    Write-ToEventLog $ExitLevel $DbgLog
    Return $ExitLevel
    #endregion
}
#endregion
