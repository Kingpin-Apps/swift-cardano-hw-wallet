//
//  Peripheral.swift
//  BleTransport
//
//  Created by Dante Puglisi on 8/4/22.
//

import Foundation
import CoreBluetooth

public class Peripheral: NSObject {
    
    private(set) weak var delegate: PeripheralDelegate!
    let cbPeripheral: CBPeripheral
    
    init(delegate: PeripheralDelegate, cbPeripheral: CBPeripheral) {
        self.delegate = delegate
        self.cbPeripheral = cbPeripheral
        
        super.init()
        
        self.cbPeripheral.delegate = self
    }
    
    public var identifier: PeripheralIdentifier {
        return PeripheralIdentifier(uuid: cbPeripheral.identifier, name: cbPeripheral.name)
    }
    
    public func prepareForCharacteristic(_ characteristicIdentifier: CharacteristicIdentifier) async throws {
        try await discoverService(characteristicIdentifier.service)
        try await discoverCharacteristic(characteristicIdentifier)
    }
    
    private func discoverService(_ serviceIdentifier: ServiceIdentifier) async throws {
        return try await withCheckedThrowingContinuation { continuation in
            discoverService(serviceIdentifier) { result in
                switch result {
                case .success:
                    continuation.resume()
                case .failure(let error):
                    continuation.resume(throwing: error)
                }
            }
        }
    }
    
    private func discoverCharacteristic(_ characteristicIdentifier: CharacteristicIdentifier) async throws {
        return try await withCheckedThrowingContinuation { continuation in
            discoverCharacteristic(characteristicIdentifier) { result in
                switch result {
                case .success:
                    continuation.resume()
                case .failure(let error):
                    continuation.resume(throwing: error)
                }
            }
        }
    }
    
    private func discoverService(_ serviceIdentifier: ServiceIdentifier, callback: @escaping (DiscoveryResult) -> Void) {
        let discoverService = DiscoverService(serviceIdentifier: serviceIdentifier, peripheral: cbPeripheral) { result in
            switch result {
            case .success:
                callback(.success)
            case .failure(let error):
                callback(.failure(error))
                return
            }
        }
        
        delegate.requestStartOperation(discoverService, on: self)
    }
    
    private func discoverCharacteristic(_ characteristicIdentifier: CharacteristicIdentifier, callback: @escaping (DiscoveryResult) -> Void) {
        let discoverCharacteristic = DiscoverCharacteristic(characteristicIdentifier: characteristicIdentifier, peripheral: cbPeripheral) { result in
            switch result {
            case .success:
                callback(.success)
            case .failure(let error):
                callback(.failure(error))
                return
            }
        }
        self.delegate.requestStartOperation(discoverCharacteristic, on: self)
    }
}

extension Peripheral: CBPeripheralDelegate {
    
    public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        delegate.didDiscoverServices()
    }
    
    public func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        delegate.didDiscoverCharacteristics()
    }
    
    public func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        delegate.didUpdateNotificationState(for: characteristic, error: error)
    }
    
    public func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        delegate.didWriteValue(for: characteristic, error: error)
    }
    
    public func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        delegate.didUpdateValueFor(characteristic: characteristic, error: error)
    }
}
