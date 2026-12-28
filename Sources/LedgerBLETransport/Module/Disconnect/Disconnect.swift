//
//  Disconnect.swift
//  BleTransport
//
//  Created by Dante Puglisi on 8/9/22.
//

import CoreBluetooth
import Foundation

/// A disconnection. It does not go through the queue: it has to work while an operation there is stuck.
class Disconnect {
    
    /// The peripheral this operation is for.
    let peripheral: CBPeripheral
    
    /// The manager responsible for this operation.
    let manager: CBCentralManager
    
    /// Callback for the disconnection attempt.
    var callback: ((DisconnectionResult) -> Void)?
    
    init(peripheral: CBPeripheral, manager: CBCentralManager, callback: ((DisconnectionResult) -> Void)?) {
        self.peripheral = peripheral
        self.manager = manager
        
        self.callback = callback
    }
    
    func start() {
        manager.cancelPeripheralConnection(peripheral)
    }
    
    func didDisconnectPeripheral(peripheral: PeripheralIdentifier) {
        complete(.disconnected(peripheral))
    }
    
    func complete(_ result: DisconnectionResult) {
        callback?(result)
        callback = nil
    }
}
