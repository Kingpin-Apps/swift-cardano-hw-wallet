//
//  Write.swift
//  BleTransport
//
//  Created by Dante Puglisi on 8/3/22.
//

import Foundation
import CoreBluetooth

class Write<T: Sendable>: WriteOperation {
    
    var finished: EmptyResponse?
    
    /// CoreBluetooth ends an unanswered write after 30 seconds.
    let deadline: TimeInterval = 30
    
    /// The peripheral this operation is for.
    let peripheral: CBPeripheral
    
    /// The characteristic to write to.
    let characteristicIdentifier: CharacteristicIdentifier
    
    /// The value to write.
    let value: T
    
    // Type of write
    let writeType: CBCharacteristicWriteType
    
    /// Callback for the write attempt.
    private var callback: ((WriteResult) -> Void)?
    
    init(characteristicIdentifier: CharacteristicIdentifier, peripheral: CBPeripheral, value: T, writeType: CBCharacteristicWriteType = .withResponse, callback: @escaping (WriteResult) -> Void) {
        self.characteristicIdentifier = characteristicIdentifier
        self.peripheral = peripheral
        self.value = value
        self.writeType = writeType
        self.callback = callback
    }
    
    func start() {
        guard
            let service = peripheral.service(with: characteristicIdentifier.service.uuid),
            let characteristic = service.characteristic(with: characteristicIdentifier.uuid)
        else {
            complete(withError: DiscoverCharacteristicError.missingCharacteristic(characteristicIdentifier))
            return
        }
        
        let property: CBCharacteristicProperties = writeType == .withoutResponse ? .writeWithoutResponse : .write
        guard characteristic.properties.contains(property) else {
            complete(withError: DiscoverCharacteristicError.missingCharacteristicProperty(property))
            return
        }
        
        peripheral.writeValue(value.toBluetoothData(), for: characteristic, type: writeType)
        
        //print("Started write to \(characteristicIdentifier.description) on \(peripheral.identifier).")
        
        if writeType == .withoutResponse {
            complete(withError: nil)
        }
    }
    
    /// The peripheral answered a write with response.
    func didWriteValue(for characteristic: CBUUID, error: Error?) {
        guard writeType == .withResponse, characteristic == characteristicIdentifier.uuid else { return }
        complete(withError: error)
    }
    
    func complete(withError error: Error?) {
        let callback = self.callback
        self.callback = nil
        if let error = error {
            callback?(.failure(error))
        } else {
            callback?(.success)
        }
        finished?()
    }
}
