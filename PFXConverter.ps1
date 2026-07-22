#requires -Version 7.0

<#
.SYNOPSIS
Converts PFX certificates to Skudonet-ready PEM files.

OUTPUT:

<OutputDirectory>
│
├── Skudonet
│   └── certificate.pem
│       (private key + full certificate chain)
│
└── Components
    ├── certificate.crt.pem
    ├── certificate.fullchain.pem
    └── certificate.key.pem
#>

param(
    [Parameter(Mandatory)]
    [ValidateScript({ Test-Path $_ -PathType Container })]
    [string]$DirectoryPath,

    [Parameter()]
    [string]$OutputDirectory = ".\ConvertedCertificates"
)


#
# Create output folders
#

$skudonetDirectory = Join-Path $OutputDirectory "Skudonet"
$componentsDirectory = Join-Path $OutputDirectory "Components"

New-Item -ItemType Directory -Force -Path $skudonetDirectory | Out-Null
New-Item -ItemType Directory -Force -Path $componentsDirectory | Out-Null


#
# Find PFX files
#

$pfxFiles = Get-ChildItem `
    -Path $DirectoryPath `
    -Filter "*.pfx" `
    -File


if (-not $pfxFiles) {
    Write-Host "No PFX files found."
    exit 0
}


Write-Host "Found $($pfxFiles.Count) PFX file(s)."


#
# Only keep files that need processing
#

$filesToProcess = foreach ($pfx in $pfxFiles) {

    $skudonetFile =
        Join-Path $skudonetDirectory "$($pfx.BaseName).pem"

    if (Test-Path $skudonetFile) {

        Write-Host ""
        Write-Host "Skipping $($pfx.Name)"
        Write-Host "Output already exists:"
        Write-Host "  $skudonetFile"

        continue
    }

    $pfx
}


if (-not $filesToProcess) {

    Write-Host ""
    Write-Host "Nothing to process."
    exit 0
}


#
# Collect passwords only for required files
#

$passwords = @{}

Write-Host ""
Write-Host "Collecting passwords for files requiring conversion..."

foreach ($pfx in $filesToProcess) {

    Write-Host ""
    Write-Host "Password required for $($pfx.Name)"

    $passwords[$pfx.FullName] =
        Read-Host "Password" -AsSecureString
}


#
# Process files
#

foreach ($pfx in $filesToProcess) {

    Write-Host ""
    Write-Host "Processing $($pfx.Name)..."

    $bstr = $null
    $collection = $null

    try {

        $bstr =
            [Runtime.InteropServices.Marshal]::SecureStringToBSTR(
                $passwords[$pfx.FullName]
            )

        $plainPassword =
            [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)


        #
        # Import complete PFX
        #

        $collection =
            [System.Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()


        $collection.Import(
            $pfx.FullName,
            $plainPassword,
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
        )


        #
        # Find leaf certificate
        #

        $leaf =
            $collection |
            Where-Object { $_.HasPrivateKey } |
            Select-Object -First 1


        if (-not $leaf) {
            throw "No certificate with private key found."
        }


        Write-Host "Certificate: $($leaf.Subject)"


        #
        # Export certificate
        #

        $leafPem =
            $leaf.ExportCertificatePem()


        #
        # Export private key
        #

        $keyPem =
            $leaf.PrivateKey.ExportPkcs8PrivateKeyPem()



        #
        # Build full chain
        #

        $chain =
            [System.Collections.Generic.List[string]]::new()

        $chain.Add($leafPem)


        foreach ($cert in $collection) {

            if ($cert.Thumbprint -eq $leaf.Thumbprint) {
                continue
            }


            #
            # Ignore root CA
            #

            if ($cert.Subject -eq $cert.Issuer) {
                continue
            }


            $chain.Add(
                $cert.ExportCertificatePem()
            )
        }


        $fullChainPem =
            $chain -join [Environment]::NewLine



        #
        # Output paths
        #

        $base = $pfx.BaseName


        $crtFile =
            Join-Path $componentsDirectory "$base.crt.pem"

        $chainFile =
            Join-Path $componentsDirectory "$base.fullchain.pem"

        $keyFile =
            Join-Path $componentsDirectory "$base.key.pem"

        $skudonetFile =
            Join-Path $skudonetDirectory "$base.pem"



        #
        # Write files
        #

        Set-Content `
            -Path $crtFile `
            -Value $leafPem `
            -Encoding ascii


        Set-Content `
            -Path $chainFile `
            -Value $fullChainPem `
            -Encoding ascii


        Set-Content `
            -Path $keyFile `
            -Value $keyPem `
            -Encoding ascii


        #
        # Skudonet format:
        #
        # private key FIRST
        # followed by full chain
        #

        Set-Content `
            -Path $skudonetFile `
            -Value (
                $keyPem +
                [Environment]::NewLine +
                $fullChainPem
            ) `
            -Encoding ascii


        Write-Host "Created:"
        Write-Host "  $skudonetFile"


    }
    catch {

        Write-Error `
            "Failed processing $($pfx.Name): $($_.Exception.Message)"

    }
    finally {

        if ($bstr) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }

        if ($collection) {
            foreach ($cert in $collection) {
                $cert.Dispose()
            }
        }
    }
}


Write-Host ""
Write-Host "Conversion complete."