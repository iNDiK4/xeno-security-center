import pytest
from pydantic import ValidationError
from app.routers.setup import InitializeRequest

def valid(**overrides):
    data={"organization_name":"XENO Lab","admin_username":"admin","admin_password":"Strong!Pass123","discovery_cidrs":["192.168.3.10/24"],"timezone":"Europe/Moscow"}
    data.update(overrides);return InitializeRequest(**data)

def test_setup_normalizes_private_networks():
    assert valid().discovery_cidrs==["192.168.3.0/24"]

@pytest.mark.parametrize("password",["short","alllowercase123!","NOLOWERCASE123!","NoDigitsHere!"])
def test_setup_rejects_weak_password(password):
    with pytest.raises(ValidationError): valid(admin_password=password)

def test_setup_rejects_public_or_overbroad_network():
    with pytest.raises(ValidationError): valid(discovery_cidrs=["8.8.8.0/24"])
    with pytest.raises(ValidationError): valid(discovery_cidrs=["10.0.0.0/8"])
