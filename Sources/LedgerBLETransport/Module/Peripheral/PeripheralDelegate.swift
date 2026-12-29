//
//  PeripheralDelegate.swift
//  BleTransport
//
//  Created by Dante Puglisi on 8/4/22.
//

import Foundation
import CoreBluetooth

protocol PeripheralDelegate: AnyObject {
    func requestStartOperation(_ operation: GATTOperation, on peripheral: Peripheral)
    func didDiscoverServices()
    func didDiscoverCharacteristics()
    func didUpdateNotificationState(for characteristic: CBCharacteristic, error: Error?)
    func didWriteValue(for characteristic: CBCharacteristic, error: Error?)
    func didUpdateValueFor(characteristic: CBCharacteristic, error: Error?)
}
