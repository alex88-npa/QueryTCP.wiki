$serviceProtocolHandshake = @{ }
#this one is applied to unknown service protocols
$serviceProtocolHandshake.Add(0, @(@(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00), @(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)))

$serviceProtocolHandshake.Add(3389, @(@(0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00), @(0x03, 0x01, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00)))
$serviceProtocolHandshake.Add(22, @(@(0x53, 0x53, 0x48, 0x5f, 0x66, 0x6f, 0x72, 0x5f, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x5f, 0x37, 0x2e, 0x37, 0x0d, 0x0a), @(0x03, 0x01, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00)))

function Test-Port {
    param([string]$Server, [int]$Port, $Report, [bool] $CheckConnection)
	
    $TcpClient = New-Object System.Net.Sockets.TCPClient
    $TcpClient.Connect($Server, $Port)
    
    if ($TCPClient.Connected) {
        Write-Verbose "[**] Connection to $($Server):$port [TCP] succeeded!"
        $report.PortStatus = "Open"
        if ($CheckConnection) {
            #temporary workaround: something is blocking the connection on ssh when trying to check the communication protocol.
            #if ($port -eq 22 ) {
            #    $report.ConnectionStatus = "N/A"
            #    return
            #}
            $TcpNetworkstream = $Tcpclient.GetStream()
            $Receivebuffer = New-Object Byte[] $TcpClient.ReceiveBufferSize
            $Sendbuffer = $serviceProtocolHandshake.Item(0)[0]
            $expectedResponse = $serviceProtocolHandshake.Item(0)[1]
        
            if ($serviceProtocolHandshake.ContainsKey($port)) {
                $Sendbuffer = $serviceProtocolHandshake.Item($port)[0]
                $expectedResponse = $serviceProtocolHandshake.Item($port)[1]
            }
        
           
	    
            try { 
                $Write = $TcpNetworkstream.Write($Sendbuffer, 0, $Sendbuffer.Length)
                Sleep -Seconds 2
                $Write = $TcpNetworkstream.Write($Sendbuffer, 0, $Sendbuffer.Length)
                Sleep -Seconds 2
                if ($TcpNetworkstream.DataAvailable) {
                    $Read = $TcpNetworkstream.Read($Receivebuffer, 0, $Receivebuffer.Length)
                }
                $report.ConnectionStatus = "OK"
                #need additional testing to check if we really have to check for the response
                #usually if an exception was not thrown until this step it means the fierwall didn't close/block it
                <#if( $Read -eq 0){break}                  
                else
                {            
                [Array]$Bytesreceived += $Receivebuffer[0..($Read -1)]
                [Array]::Clear($Receivebuffer, 0, $Read)
                #$report.ConnectionStatus = "OK" 
                } 
                $report.ConnectionStatus = "OK" 

               
                <#if(@(Compare-Object $expectedResponse $Bytesreceived -sync 0).Length -eq 0 )
                {
                 $report.ConnectionStatus = "OK"  
                } 
                else
                {
                   $report.ConnectionStatus = "Not OK"
                }#>
            
                $Tcpclient.GetStream().Close()
                $TcpClient.Close()
            }
            catch {
                Write-Verbose "[!!!] Connection to $($Server):$port [TCP] was closed! $($_.Exception.Message)"
                $report.ConnectionStatus = $($_.Exception.Message)
            }
        }
        <#}
        else
        {
            $report.ConnectionStatus = "Unknown service protocol"
        }#>
    }
    else {
        Write-Verbose "[!!!] Connection to $($Server):$port [TCP] Failed!" $($_.Exception.Message)
        $report.PortStatus = "Closed"
        $report.ConnectionStatus = "N/A"
    }  
}

function Query-TCPPort {
    <#    
.SYNOPSIS    
    Query list of TCP ports over a list of Servers  
    
.DESCRIPTION  
    For each port check if port is reachable on the list of servers. 
    Optionally check if communication works over open ports.[Alpha version - not all ports work the same.]
     
.PARAMETER Servers  
    List of servers to test the ports on.
      
.PARAMETER Ports  
    Lis of ports to check 
       
.PARAMETER tcp  
    Use tcp port 
                 
.NOTES    
    Name: Query-TCPPort.ps1  
    Author: AI - CAS Cyber&Infra  
    DateCreated: 22 Oct 2020   
    List of Ports: http://www.iana.org/assignments/port-numbers  
      
    To Do:  
        Improve port communition check capability. On some ports like 80, 443, 22 it seems that connection gets stuck when trying to send packets to the server.         
     
.EXAMPLE    
    Query-TcpPort -Servers server -Ports 3389
    Checks port 3389 on server 'server' to see if it is listening. 
 
         
.EXAMPLE    
    Query-TcpPort -Servers server -Ports 3389 -CheckConnection
    Checks port 3389 on server 'server' to see if it is listening and test if communication actually works with the open port.
    
.EXAMPLE    
    'server' | Test-Port -port 80  
    Checks port 80 on server 'server' to see if it is listening 
      
.EXAMPLE    
    Query-TcpPort -Servers @("server1","server2") -Ports 80,3389  
    Checks port 80,3389 on server1 and server2 to see if it is listening  
 
  
.EXAMPLE    
    Query-TcpPort -Servers (Get-Content hosts.txt) -Ports 80  
    Checks port 80 on servers in host file to see if it is listening 
        
.EXAMPLE    
    Query-TcpPort -Servers (Get-Content hosts.txt) -Ports @(1..59)  
    Checks a range of ports from 1-59 on all servers in the hosts.txt file

.EXAMPLE    
    Query-TcpPort -Servers (Get-Content hosts.txt) -Ports (Get-Content ports.txt) 
    Checks ports from file ports.txt on all servers in the hosts.txt file  	

.EXAMPLE    
    Query-TcpPort -Servers (Get-Content hosts.txt) -Ports (Get-Content ports.txt) -$DontCheckIfReachable
    Checks ports from file ports.txt on all servers in the hosts.txt file, don't check if targets are reachable

.EXAMPLE    
    Query-TcpPort -Servers (Get-Content hosts.txt) -Ports (Get-Content ports.txt) -$DontCheckIfReachable -CheckConnection
    Checks ports from file ports.txt on all servers in the hosts.txt file, don't check if targets are reachable 
    and test if communication actually works with the open port.
            
#>   
    param(#List of server IPs to check
          [array]$Servers, 
          #List of ports to check
          [array]$Ports, 
          #Perform TCP connection and try to send and receive data to see if connection actually works
          [switch] $CheckConnection, 
          #Ignore ping check before checking ports status
          [switch] $DontCheckIfReachable,

          [switch]$verbose)
   
    if ($Verbose.IsPresent) {
        $VerbosePreference = "continue"
    }
    
    #Typically you never do this, but in this case I felt it was for the benefit of the function  
    #as any errors will be noted in the output of the report          
    $ErrorActionPreference = "SilentlyContinue"  
        
    $report = @() 
    #Create temporary holder   
    $temp = "" | Select Timestamp, Server, Port, PortStatus, ConnectionStatus
    $UnreachableServersLog = Join-Path $env:TEMP notreachable.tmp
    $ReachableServersLog = Join-Path $env:TEMP reachable.tmp 

    if (Test-Path $UnreachableServersLog) {
        $UnreachableServers = Get-Content $UnreachableServersLog
    }
    if (Test-Path $ReachableServersLog) {
        $ReachableServers = Get-Content $ReachableServersLog
    }
    ForEach ($Port in $Ports) {  
        ForEach ($Server in $Servers) {
            #if server has not been pinged or is unreachable
            #Create temporary holder   
            $server = $server.Trim()
            $temp = "" | Select Timestamp, Server, Port, PortStatus, ConnectionStatus
            $timestamp = (Get-Date).tostring("dd-MM-yyyy hh:mm:ss")
            $temp.Timestamp = $timestamp
            $temp.Server = $Server
            $temp.Port = $Port
            Write-Verbose "[$timestamp] - Checking $Server on $Port..."
            if (($UnreachableServers -NotContains $Server) -And !$DontCheckIfReachable.IsPresent) {
                #check if server has not been pinged
                if ($ReachableServers -NotContains $Server) {
                    if ( Test-Connection $server  -quiet) {
                
                        Write-Verbose "[$timestamp] - $Server ping ok."
                        Add-content $ReachableServersLog -value $Server
                        Test-Port $Server $Port $temp $CheckConnection.IsPresent
                        $report += $temp
                    }
                    else {
                        $timestamp = (Get-Date).tostring("dd-MM-yyyy hh:mm:ss")
                        Write-Verbose "[$timestamp] - $Server not reachable."
                        Add-content $UnreachableServersLog -value $Server
				
                    }
                }
                #server is reachable and has already been pinged
                else {
                    
                    Test-Port $Server $Port $temp $CheckConnection.IsPresent
                    $report += $temp
                }
            }
            #check port without ping checks
            else {
                   Test-Port $Server $Port $temp $CheckConnection.IsPresent
                   $report += $temp
                }
        }

    }
    #Generate Report  
    return $report 
}